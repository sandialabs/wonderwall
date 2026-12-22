"""TCP port forwarding to per-entry configurable hosts."""

import asyncio
import functools
import logging
import uuid

from wonderwall.https_proxy import relay
from wonderwall.transfer_stats import TransferStats

log = logging.getLogger(__name__)


async def _handle_forward_connection(
    target_host: str,
    listen_port: int,
    target_port: int,
    client_r: asyncio.StreamReader,
    client_w: asyncio.StreamWriter,
) -> None:
    """Relay a single accepted connection to (target_host, target_port).

    Connects directly via asyncio.open_connection rather than through
    proxy_config.open_upstream_connection -- that machinery routes wonderwall's
    own internet egress through a configured corporate forward proxy, whereas
    a FORWARD_PORTS target is a local/Docker-host route where that would be
    semantically wrong.
    """
    addr = client_w.get_extra_info("peername")
    request_id = str(uuid.uuid4())[:8]
    target_label = f"{target_host}:{target_port}"

    try:
        target_r, target_w = await asyncio.open_connection(target_host, target_port)
    except (ConnectionError, OSError) as e:
        log.warning(
            "[%s] :%d %s: could not connect to %s: %s",
            request_id,
            listen_port,
            addr,
            target_label,
            e,
        )
        client_w.close()
        return

    log.info("[%s] %s → :%d → %s", request_id, addr, listen_port, target_label)
    transfer_stats = TransferStats(request_id, addr, target_label)

    async def client_to_target():
        try:
            while data := await client_r.read(4096):
                target_w.write(data)
                transfer_stats.bytes_upstream += len(data)
                await target_w.drain()
                transfer_stats.log_transfer_update()
        except (ConnectionError, OSError, asyncio.IncompleteReadError) as e:
            log.warning(
                "[%s] %s → :%d → %s: client-to-target error: %s",
                request_id,
                addr,
                listen_port,
                target_label,
                e,
            )
        finally:
            try:
                target_w.write_eof()
            except OSError as e:
                log.warning(
                    "[%s] %s → :%d → %s: error sending EOF to target: %s",
                    request_id,
                    addr,
                    listen_port,
                    target_label,
                    e,
                )

    await asyncio.gather(
        client_to_target(),
        relay(target_r, client_w, transfer_stats),
    )
    client_w.close()


async def start_port_forwarders(
    forward_ports: list[tuple[str, int, int]],
) -> list[asyncio.base_events.Server]:
    """Start one TCP listener per validated FORWARD_PORTS entry, forwarding to its configured host.

    Returns the list of started servers without calling serve_forever() --
    the caller is responsible for driving them alongside wonderwall's other
    asyncio servers. Returns [] if no ports are configured.
    """
    servers = []
    for target_host, listen_port, target_port in forward_ports:
        handler = functools.partial(
            _handle_forward_connection, target_host, listen_port, target_port
        )
        server = await asyncio.start_server(handler, "0.0.0.0", listen_port)
        log.info(
            "Started port forwarding 0.0.0.0:%d -> %s:%d",
            listen_port,
            target_host,
            target_port,
        )
        servers.append(server)
    return servers
