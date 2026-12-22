"""
SNI Pass-Through Proxy + Static File Server + DNS Server (asyncio)
==================================================================
Port 443 : TLS pass-through, routed by SNI hostname
Port 80  : Plain HTTP static file server
Port 53  : DNS server — answers all A queries with the server's IP
"""

import asyncio
import contextlib
import functools
import logging

from wonderwall.config import ConfigError, check_bind_preconditions, validate_config
from wonderwall.dns import run_dns_server
from wonderwall.http_proxy import run_http_proxy_and_static_server
from wonderwall.https_proxy import handle_tls
from wonderwall.logging_configuration import setup_logger
from wonderwall.port_forward import start_port_forwarders
from wonderwall.supervisor import start_supervised

log = logging.getLogger(__name__)


async def main():
    """Start the SNI proxy, DNS server, static HTTP server, and any configured port forwarders."""
    setup_logger()
    try:
        config = validate_config()
    except ConfigError as e:
        log.error("%s", e)
        raise SystemExit(1) from None

    try:
        check_bind_preconditions(config)
    except ConfigError as e:
        log.error("%s", e)
        raise SystemExit(1) from None

    server = await asyncio.start_server(
        functools.partial(handle_tls, config), "0.0.0.0", config.https_port
    )
    log.info("SNI proxy on :%d", config.https_port)
    forward_servers = await start_port_forwarders(config.forward_ports)

    # DNS and static servers run in their own supervised threads — both blocking but
    # lightweight. If either stops, the failure propagates out of the gather below.
    loop = asyncio.get_running_loop()
    service_failures = [
        start_supervised("DNS server", functools.partial(run_dns_server, config), loop),
        start_supervised(
            "HTTP proxy",
            functools.partial(run_http_proxy_and_static_server, config),
            loop,
        ),
    ]

    all_servers = [server, *forward_servers]
    try:
        async with contextlib.AsyncExitStack() as stack:
            for s in all_servers:
                await stack.enter_async_context(s)
            await asyncio.gather(
                *(s.serve_forever() for s in all_servers), *service_failures
            )
    except Exception:
        log.critical("A service stopped; shutting down", exc_info=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    asyncio.run(main())
