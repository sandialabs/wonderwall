"""SNI extraction and TLS pass-through proxy."""

import asyncio
import logging
import os
import re
import socket
import struct
import uuid

from wonderwall import proxy_config
from wonderwall.config import env_int
from wonderwall.support.hostname import is_valid_hostname
from wonderwall.transfer_stats import TransferStats

log = logging.getLogger(__name__)


def _escape_with_single_wildcards(s: str) -> str:
    """Escape s for regex, replacing * with [^.]* (matches within one label only)."""
    return r"[^.]*".join(re.escape(part) for part in s.split("*"))


def _wildcard_to_regex(pattern: str) -> re.Pattern:
    """Convert a wildcard host pattern to a compiled regex for fullmatch.

    '*.foo.com' (leading *.) matches any number of subdomain levels.
    'pre*.foo.com' (* within a label) matches only within that single label (no dots).
    """
    if pattern.startswith("*."):
        regex = r".+\." + _escape_with_single_wildcards(pattern[2:])
    else:
        regex = _escape_with_single_wildcards(pattern)
    return re.compile(regex)


def _parse_allowed_hosts(env_val: str | None) -> list[re.Pattern] | None:
    """Parse ALLOWED_HOSTS env var into compiled wildcard patterns, or None to allow all."""
    if not env_val:
        return None
    return [_wildcard_to_regex(p.strip()) for p in env_val.split(",") if p.strip()]


_TLS_CONTENT_TYPE_HANDSHAKE = 0x16
_TLS_HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
_TLS_EXTENSION_SNI = 0x0000
_TLS_SNI_NAME_TYPE_HOST = 0x00

STATIC_DOMAIN = os.getenv(
    "STATIC_DOMAIN", socket.gethostname()
)  # HTTP-only host, never TLS proxied
ALLOWED_HOSTS = _parse_allowed_hosts(
    os.getenv("ALLOWED_HOSTS")
)  # None = allow any SNI hostname
UPSTREAM_PORT = env_int("UPSTREAM_PORT", 443, 1, 65535)
MAX_CLIENT_HELLO_BYTES = 16384  # TLS record payload limit
CLIENT_HELLO_TIMEOUT = float(os.getenv("CLIENT_HELLO_TIMEOUT", "10"))
_TLS_RECORD_HEADER_LEN = 5


def extract_sni(data: bytes) -> str | None:
    """Parse the SNI hostname from a TLS ClientHello record.

    Walks the record by hand (record header, handshake header, version, random,
    session id, cipher suites, compression methods, then the extensions list) until
    it reaches the server_name extension (type 0x0000), and returns the first
    host_name entry in it.

    ``data`` should be the complete ClientHello record, as returned by
    ``read_client_hello``. This function never raises on malformed input and never
    returns a partial result: any length field that points past the available data
    (or past the extension that contains it) is treated as a parse failure rather
    than being truncated to fit. That matters because the result is used for the
    ``STATIC_DOMAIN`` check, the ``ALLOWED_HOSTS`` decision and the upstream dial,
    so a shortened name could be mistaken for a different, allowed host.

    Args:
        data: Raw bytes starting at the TLS record header (content type 0x16).

    Returns:
        The SNI hostname, or ``None`` if ``data`` is not a ClientHello, has no SNI
        extension, is truncated or internally inconsistent (extension or name
        length overrunning the data, name type other than host_name), or the name
        is not ASCII or not a valid hostname (see ``is_valid_hostname``).
        Malformed or invalid input logs a warning; an invalid hostname is logged
        with ``%r`` so control characters are escaped.
    """
    try:
        if len(data) < 5 or data[0] != _TLS_CONTENT_TYPE_HANDSHAKE:
            return None
        pos = 5
        if data[pos] != _TLS_HANDSHAKE_TYPE_CLIENT_HELLO:
            return None
        pos += 4 + 2 + 32  # type, length, version, random
        sid_len = data[pos]
        pos += 1 + sid_len  # session id
        cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2 + cs_len  # cipher suites
        cm_len = data[pos]
        pos += 1 + cm_len  # compression methods
        if pos + 2 > len(data):
            return None
        ext_end = pos + 2 + struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        while pos + 4 <= ext_end:
            ext_type = struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
            ext_len = struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
            if ext_type == _TLS_EXTENSION_SNI:
                ext_data_end = pos + ext_len
                if ext_data_end > len(data):
                    log.warning("Ignoring SNI: extension truncated")
                    return None
                list_len = struct.unpack("!H", data[pos : pos + 2])[0]
                name_type = data[pos + 2]
                name_len = struct.unpack("!H", data[pos + 3 : pos + 5])[0]
                pos += 5
                if (
                    name_type != _TLS_SNI_NAME_TYPE_HOST
                    or list_len + 2 > ext_len
                    or pos + name_len > ext_data_end
                ):
                    log.warning("Ignoring SNI: inconsistent lengths or name type")
                    return None
                name = data[pos : pos + name_len].decode("ascii")
                if not is_valid_hostname(name):
                    log.warning("Ignoring invalid SNI hostname: %r", name)
                    return None
                return name
            pos += ext_len
    except (IndexError, struct.error, UnicodeDecodeError) as e:
        log.warning("Failed to parse SNI from packet: %s", e)
    return None


async def read_client_hello(reader: asyncio.StreamReader) -> bytes | None:
    """Read one complete TLS record from the client, or return None if it isn't a
    well-formed handshake record, is oversized, or doesn't arrive in time.

    A single ``read()`` returns whatever is buffered, so a ClientHello split across
    TCP segments (or larger than any fixed peek size) would otherwise be parsed
    partially. The record length in the header tells us exactly how much to wait for.
    """

    async def _read() -> bytes | None:
        header = await reader.readexactly(_TLS_RECORD_HEADER_LEN)
        if header[0] != _TLS_CONTENT_TYPE_HANDSHAKE:
            return None
        length = struct.unpack("!H", header[3:5])[0]
        if length == 0 or length > MAX_CLIENT_HELLO_BYTES:
            return None
        return header + await reader.readexactly(length)

    try:
        return await asyncio.wait_for(_read(), CLIENT_HELLO_TIMEOUT)
    except TimeoutError:
        log.warning("Timed out waiting for complete ClientHello")
    except asyncio.IncompleteReadError:
        log.warning("Connection closed before complete ClientHello")
    return None


async def relay(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    transfer_stats: TransferStats = None,
):
    """Forward bytes from reader → writer until EOF."""
    try:
        while data := await reader.read(4096):
            writer.write(data)
            if transfer_stats:
                transfer_stats.bytes_downstream += len(data)
                transfer_stats.log_transfer_update()
            await writer.drain()
    except (ConnectionError, OSError, asyncio.IncompleteReadError) as e:
        log.warning("Relay error: %s", e)
    finally:
        try:
            writer.close()
        except OSError as e:
            log.warning("Error closing relay writer: %s", e)
    if transfer_stats:
        transfer_stats.log_transfer_update(True)


async def handle_tls(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter):
    """Accept a TLS connection, extract the SNI hostname, and relay traffic to the upstream."""
    addr = client_w.get_extra_info("peername")
    request_id = str(uuid.uuid4())[:8]  # Short 8-character request ID for readability
    start_time = asyncio.get_event_loop().time()

    try:
        # Read the whole ClientHello record; it is replayed to the upstream below.
        peeked = await read_client_hello(client_r)
        hostname = extract_sni(peeked) if peeked else None

        if not hostname:
            log.warning("[%s] %s: no SNI, closing", request_id, addr)
            return

        if STATIC_DOMAIN and hostname == STATIC_DOMAIN:
            log.warning("[%s] %s: %r is HTTP-only, closing", request_id, addr, hostname)
            return

        if ALLOWED_HOSTS is not None and not any(
            p.fullmatch(hostname) for p in ALLOWED_HOSTS
        ):
            log.warning(
                "[%s] %s: %r not in allowed hosts, closing", request_id, addr, hostname
            )
            return

        log.info("[%s] %s → %r", request_id, addr, hostname)
        upstream_r, upstream_w = await proxy_config.open_upstream_connection(
            hostname, UPSTREAM_PORT
        )

        # Create transfer stats tracker
        transfer_stats = TransferStats(request_id, addr, hostname)

        # Forward client data upstream. Use write_eof() instead of close() so
        # upstream_r stays open to receive the upstream's response.
        async def client_to_upstream():
            try:
                upstream_w.write(peeked)
                transfer_stats.bytes_upstream += len(peeked)
                await upstream_w.drain()
                transfer_stats.log_transfer_update()

                while data := await client_r.read(4096):
                    upstream_w.write(data)
                    transfer_stats.bytes_upstream += len(data)
                    await upstream_w.drain()
                    transfer_stats.log_transfer_update()
            except (ConnectionError, OSError, asyncio.IncompleteReadError) as e:
                log.warning(
                    "[%s] %s → %r: client-to-upstream error: %s",
                    request_id,
                    addr,
                    hostname,
                    e,
                )
            finally:
                try:
                    upstream_w.write_eof()
                except OSError as e:
                    log.warning(
                        "[%s] %s → %r: error sending EOF to upstream: %s",
                        request_id,
                        addr,
                        hostname,
                        e,
                    )

        await asyncio.gather(
            client_to_upstream(),
            relay(upstream_r, client_w, transfer_stats),
        )

    except (ConnectionError, OSError) as e:
        log.error("[%s] %s: %s", request_id, addr, e)
    finally:
        # Log connection close with duration if connection was established
        if "hostname" in locals() and "start_time" in locals():
            duration = asyncio.get_event_loop().time() - start_time
            log.info(
                "[%s] %s → %r: connection closed after %.2fs",
                request_id,
                addr,
                hostname,
                duration,
            )
        client_w.close()
