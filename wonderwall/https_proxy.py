"""SNI extraction and TLS pass-through proxy."""

import asyncio
import logging
import struct
import uuid

from wonderwall import proxy_config
from wonderwall.config import Config
from wonderwall.support.hostname import is_valid_hostname
from wonderwall.transfer_stats import TransferStats

log = logging.getLogger(__name__)


_TLS_CONTENT_TYPE_HANDSHAKE = 0x16
_TLS_HANDSHAKE_TYPE_CLIENT_HELLO = 0x01
_TLS_EXTENSION_SNI = 0x0000
_TLS_SNI_NAME_TYPE_HOST = 0x00

MAX_CLIENT_HELLO_BYTES = 16384  # TLS record payload limit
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


async def read_client_hello(
    reader: asyncio.StreamReader, timeout: float
) -> bytes | None:
    """Read one complete TLS record from the client, or return None if it isn't a
    well-formed handshake record, is oversized, or doesn't arrive in time.

    A single ``read()`` returns whatever is buffered, so a ClientHello split across
    TCP segments (or larger than any fixed peek size) would otherwise be parsed
    partially. The record length in the header tells us exactly how much to wait for.
    ``timeout`` (CLIENT_HELLO_TIMEOUT) bounds the whole read.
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
        return await asyncio.wait_for(_read(), timeout)
    except TimeoutError:
        log.warning("Timed out waiting for complete ClientHello")
    except asyncio.IncompleteReadError:
        log.warning("Connection closed before complete ClientHello")
    return None


def _log_relay_error(label: str, kind: str, peer: str, e: Exception) -> None:
    """Log a relay read/write error.

    A peer reset or broken pipe just means that side closed the connection without
    a clean shutdown, which is routine for a proxy, so it is logged at INFO as a
    close rather than an error. Anything else is a WARNING.

    Args:
        label: Log prefix (connection id, direction).
        kind: "read" or "write".
        peer: The side that closed the connection ("client" or "upstream").
        e: The exception raised.
    """
    if isinstance(e, ConnectionResetError | BrokenPipeError):
        log.info(
            "%s%s closed the connection (%s: %s)", label, peer, type(e).__name__, e
        )
    else:
        log.warning("%sRelay %s error: %s", label, kind, e)


def _take_buffered(reader: asyncio.StreamReader) -> bytes:
    """Return (and discard) the bytes still buffered in ``reader``.

    Once a connection error is stored on a StreamReader, ``read()`` raises it
    immediately even if data received before the error is still buffered, and
    there is no public API to get that data. Reading the private ``_buffer``
    is the only way to forward it; fall back to nothing if it ever goes away.
    """
    buffer = getattr(reader, "_buffer", None)
    if not isinstance(buffer, bytearray):
        return b""
    data = bytes(buffer)
    buffer.clear()
    return data


async def relay(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    transfer_stats: TransferStats = None,
    *,
    upstream: bool = False,
    label: str = "",
):
    """Forward bytes from reader → writer until the reader ends.

    - Clean EOF on the reader: half-close the writer (write_eof) so the opposite
      direction can keep flowing (TCP half-close).
    - Error on the reader (e.g. the peer reset): forward whatever was already
      received but not yet relayed, then fully close the writer. The reader's
      peer is gone, so nothing more can flow in either direction, and closing
      the writer is what ends the opposite relay instead of leaving it waiting
      on a peer that may never close.
    - Error on the writer: close it; the opposite relay sees the same failure
      on its reader and closes the other side.

    ``close()`` flushes anything still buffered before sending FIN. The caller
    closes both transports once both directions end.

    Args:
        reader: Source stream.
        writer: Destination stream.
        transfer_stats: Optional byte accounting.
        upstream: Count bytes as client → upstream instead of upstream → client.
        label: Prefix for log messages (connection id, direction).
    """

    def count(n: int) -> None:
        if transfer_stats:
            if upstream:
                transfer_stats.bytes_upstream += n
            else:
                transfer_stats.bytes_downstream += n
            transfer_stats.log_transfer_update()

    try:
        while True:
            try:
                data = await reader.read(4096)
            except (ConnectionError, OSError) as e:
                _log_relay_error(
                    label, "read", "upstream" if not upstream else "client", e
                )
                if remaining := _take_buffered(reader):
                    writer.write(remaining)
                    count(len(remaining))
                writer.close()
                return
            if not data:
                break
            writer.write(data)
            count(len(data))
            await writer.drain()
    except (ConnectionError, OSError, asyncio.IncompleteReadError) as e:
        _log_relay_error(label, "write", "client" if not upstream else "upstream", e)
        writer.close()
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except OSError as e:
            log.warning("%sError sending EOF on relay writer: %s", label, e)


async def handle_tls(
    config: Config,
    client_r: asyncio.StreamReader,
    client_w: asyncio.StreamWriter,
):
    """Accept a TLS connection, extract the SNI hostname, and relay traffic to the upstream.

    Bind `config` with functools.partial when passing this to asyncio.start_server.
    """
    addr = client_w.get_extra_info("peername")
    request_id = str(uuid.uuid4())[:8]  # Short 8-character request ID for readability
    start_time = asyncio.get_event_loop().time()

    try:
        # Read the whole ClientHello record; it is replayed to the upstream below.
        peeked = await read_client_hello(client_r, config.client_hello_timeout)
        hostname = extract_sni(peeked) if peeked else None

        if not hostname:
            log.warning("[%s] %s: no SNI, closing", request_id, addr)
            return

        if config.static_domain and hostname == config.static_domain:
            log.warning("[%s] %s: %r is HTTP-only, closing", request_id, addr, hostname)
            return

        if config.allowed_hosts is not None and not any(
            p.fullmatch(hostname) for p in config.allowed_hosts
        ):
            log.warning(
                "[%s] %s: %r not in allowed hosts, closing", request_id, addr, hostname
            )
            return

        log.info("[%s] %s → %r", request_id, addr, hostname)
        upstream_r, upstream_w = await proxy_config.open_upstream_connection(
            config, hostname, config.upstream_port
        )

        # Create transfer stats tracker
        transfer_stats = TransferStats(request_id, addr, hostname)

        # Replay the ClientHello already consumed from client_r, then relay both
        # directions. relay() half-closes on EOF and tears down the other side
        # on a connection error, so neither direction can outlive a dead peer.
        upstream_w.write(peeked)
        transfer_stats.bytes_upstream += len(peeked)
        transfer_stats.log_transfer_update()

        prefix = f"[{request_id}] {addr} → {hostname!r}: "
        try:
            await asyncio.gather(
                relay(
                    client_r,
                    upstream_w,
                    transfer_stats,
                    upstream=True,
                    label=prefix + "client-to-upstream: ",
                ),
                relay(
                    upstream_r,
                    client_w,
                    transfer_stats,
                    label=prefix + "upstream-to-client: ",
                ),
            )
        finally:
            upstream_w.close()
            transfer_stats.log_transfer_update(True)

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
