import asyncio
import dataclasses
import logging
import os
import re
import socket
import threading
import time
from collections import namedtuple
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest

import wonderwall.https_proxy as proxy_module
from tests.helpers import make_config
from wonderwall.http_proxy import HttpProxyHandler

log = logging.getLogger(__name__)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Server on port {port} did not start within {timeout}s")


@pytest.fixture()
def static_server(tmp_path):
    """Starts a real HTTPServer on a random port serving from a temp directory.

    The handler's Config starts as make_config() with an all-ports HTTP upstream
    allowance (tests use ephemeral upstream ports) and static_domain "127.0.0.1".
    Call ``static_server.configure(**overrides)`` to change Config fields for the
    requests that follow.
    """
    port = _free_port()
    state = {
        "config": make_config(
            http_port=port,
            static_dir=str(tmp_path),
            static_domain="127.0.0.1",
            http_upstream_ports=frozenset(range(1, 65536)),
        )
    }

    def handler(*args, **kwargs):
        return HttpProxyHandler(
            *args, directory=str(tmp_path), config=state["config"], **kwargs
        )

    def configure(**overrides):
        state["config"] = dataclasses.replace(state["config"], **overrides)

    server = ThreadingHTTPServer(("127.0.0.1", port), handler)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_for_port(port)

    ServerInfo = namedtuple("ServerInfo", ["base_url", "root", "configure"])
    yield ServerInfo(
        base_url=f"http://127.0.0.1:{port}", root=tmp_path, configure=configure
    )

    server.shutdown()
    thread.join(timeout=2.0)


@pytest.fixture()
def upstream_server(tmp_path):
    """Starts a second real HTTPServer on a random port for use as an HTTP upstream."""
    port = _free_port()
    root = tmp_path / "upstream"
    root.mkdir()
    handler = partial(SimpleHTTPRequestHandler, directory=str(root))
    server = HTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_for_port(port)

    UpstreamInfo = namedtuple("UpstreamInfo", ["base_url", "root", "port"])
    yield UpstreamInfo(base_url=f"http://127.0.0.1:{port}", root=root, port=port)

    server.shutdown()
    thread.join(timeout=2.0)


@pytest.fixture()
def method_upstream_server(tmp_path):
    """HTTPServer that responds 200 to any HTTP method, echoing the method in the body."""
    from http.server import BaseHTTPRequestHandler

    class AnyMethodHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # suppress output

        def handle_request(self):
            body = f"{self.command} OK".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = (
            handle_request
        )

    port = _free_port()
    server = HTTPServer(("127.0.0.1", port), AnyMethodHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_for_port(port)

    UpstreamInfo = namedtuple("UpstreamInfo", ["base_url", "root", "port"])
    yield UpstreamInfo(base_url=f"http://127.0.0.1:{port}", root=tmp_path, port=port)

    server.shutdown()
    thread.join(timeout=2.0)


@pytest.fixture()
def recording_proxy():
    """Stub forward proxy that records the request line of every request and replies 200.

    Stands in for the upstream (corporate) proxy so tests can assert exactly what
    the wonderwall HTTP proxy sent upstream. Yields ProxyInfo(url, received):
    `url` is the value to use for Config.proxy_url, and `received` is a list
    of raw request lines (e.g. "GET http://allowed.com/x HTTP/1.1"), in arrival
    order. An empty list means nothing was forwarded.
    """
    from http.server import BaseHTTPRequestHandler

    received: list[str] = []
    received_headers: list[list[tuple[str, str]]] = []
    received_bodies: list[bytes] = []

    class RecordingHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass  # suppress output

        def handle_request(self):
            received.append(self.requestline)
            received_headers.append(list(self.headers.items()))
            length = self.headers.get("Content-Length", "0")
            received_bodies.append(
                self.rfile.read(int(length)) if length.isdigit() else b""
            )
            body = b"stub OK"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = (
            handle_request
        )

    port = _free_port()
    server = ThreadingHTTPServer(("127.0.0.1", port), RecordingHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _wait_for_port(port)

    ProxyInfo = namedtuple(
        "ProxyInfo", ["url", "received", "received_headers", "received_bodies"]
    )
    yield ProxyInfo(
        url=f"http://127.0.0.1:{port}",
        received=received,
        received_headers=received_headers,
        received_bodies=received_bodies,
    )

    server.shutdown()
    thread.join(timeout=2.0)


@pytest.fixture()
def proxy_server():
    """Starts a real SNI proxy backed by an echo upstream, both on random ports."""
    upstream_port = _free_port()
    proxy_port = _free_port()

    state = {
        "config": make_config(
            upstream_port=upstream_port,
            allowed_hosts=[re.compile(r"localhost")],
            static_domain="",
        )
    }

    def handle(reader, writer):
        return proxy_module.handle_tls(state["config"], reader, writer)

    def configure(**overrides):
        state["config"] = dataclasses.replace(state["config"], **overrides)

    loop = asyncio.new_event_loop()
    servers = {}

    async def echo_handler(reader, writer):
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        except OSError:
            log.exception("echo_handler: error while echoing data")
        finally:
            try:
                writer.close()
            except OSError:
                log.exception("echo_handler: error while closing writer")

    async def start():
        servers["upstream"] = await asyncio.start_server(
            echo_handler,
            "",
            upstream_port,  # all interfaces: works for both 127.0.0.1 and ::1
        )
        servers["proxy"] = await asyncio.start_server(handle, "127.0.0.1", proxy_port)

    loop.run_until_complete(start())
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    _wait_for_port(proxy_port)

    ProxyInfo = namedtuple("ProxyInfo", ["proxy_port", "upstream_port", "configure"])
    yield ProxyInfo(
        proxy_port=proxy_port, upstream_port=upstream_port, configure=configure
    )

    async def stop():
        for s in servers.values():
            s.close()
            await s.wait_closed()

    asyncio.run_coroutine_threadsafe(stop(), loop).result(timeout=5.0)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=2.0)
    loop.close()


@pytest.fixture()
def real_squid_proxy():
    """Yields the URL of a real Squid forward proxy for integration testing, skipping if unavailable.

    Set via WONDERWALL_TEST_SQUID_PROXY (see .github/workflows/ci.yml), never HTTPS_PROXY --
    the latter is picked up by validate_config() as Config.proxy_url, so setting it globally
    would silently route every other test that builds a config from the environment through a
    real proxy for the whole session.
    """
    proxy_url = os.environ.get("WONDERWALL_TEST_SQUID_PROXY")
    if not proxy_url:
        pytest.skip(
            "WONDERWALL_TEST_SQUID_PROXY not set; no real Squid proxy available for this test"
        )
    return proxy_url
