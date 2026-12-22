"""Tests for wonderwall TCP port forwarding (wonderwall/port_forward.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
import socket
import threading
import time
from collections import namedtuple

import pytest

from wonderwall.port_forward import start_port_forwarders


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


def _connect_send_and_recv(port: int, data: bytes, timeout: float = 3.0) -> bytes:
    with socket.socket() as s:
        s.settimeout(timeout)
        s.connect(("127.0.0.1", port))
        s.sendall(data)
        s.shutdown(socket.SHUT_WR)
        received = b""
        try:
            while chunk := s.recv(4096):
                received += chunk
        except TimeoutError:
            pass
        return received


# ─────────────────────────────────────────────
# Integration: real forwarder relaying to a real target
# ─────────────────────────────────────────────


@pytest.fixture()
def forward_target_server():
    """Starts a real echo asyncio server on a random port, standing in for a host service."""
    port = _free_port()

    async def echo_handler(reader, writer):
        try:
            while data := await reader.read(4096):
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except OSError:
                pass

    loop = asyncio.new_event_loop()
    servers = {}

    async def start():
        servers["target"] = await asyncio.start_server(echo_handler, "127.0.0.1", port)

    loop.run_until_complete(start())
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    _wait_for_port(port)

    yield port

    async def stop():
        servers["target"].close()
        await servers["target"].wait_closed()

    asyncio.run_coroutine_threadsafe(stop(), loop).result(timeout=5.0)
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=2.0)
    loop.close()


@pytest.fixture()
def running_forwarder():
    """Starts real port-forward servers per FORWARD_PORTS set by the test."""
    loop = asyncio.new_event_loop()
    state = {}

    def _start(forward_ports):
        async def start():
            state["servers"] = await start_port_forwarders(forward_ports)

        loop.run_until_complete(start())
        thread = threading.Thread(target=loop.run_forever, daemon=True)
        thread.start()
        state["thread"] = thread
        for _, listen_port, _ in forward_ports:
            _wait_for_port(listen_port)
        return ForwarderInfo(listen_ports=[lp for _, lp, _ in forward_ports])

    ForwarderInfo = namedtuple("ForwarderInfo", ["listen_ports"])
    yield _start

    async def stop():
        for s in state.get("servers", []):
            s.close()
            await s.wait_closed()

    if "servers" in state:
        asyncio.run_coroutine_threadsafe(stop(), loop).result(timeout=5.0)
        loop.call_soon_threadsafe(loop.stop)
        state["thread"].join(timeout=2.0)
    loop.close()


class TestPortForwardRelay:
    def test_relays_bytes_to_target_and_back(
        self, forward_target_server, running_forwarder
    ):
        """Bytes sent to the listen port are relayed to the target and echoed back.

        Pre-conditions:
            - An echo server listens on a random target port.
            - The running_forwarder fixture can start real forwarders.
        Steps:
            1. Start a forwarder from a free listen port to the echo server.
            2. Connect to the listen port, send b"hello wonderwall" and read
               until EOF.
        Expected results:
            - The received bytes equal the bytes sent.
        """
        # Arrange
        listen_port = _free_port()
        running_forwarder([("127.0.0.1", listen_port, forward_target_server)])

        # Act
        received = _connect_send_and_recv(listen_port, b"hello wonderwall")

        # Assert
        assert received == b"hello wonderwall"

    def test_supports_port_remapping(self, forward_target_server, running_forwarder):
        """A forwarder listening on one port reaches a target on another port.

        Pre-conditions:
            - An echo server listens on a random target port.
            - The forwarder's listen port differs from the target port.
        Steps:
            1. Start a forwarder from a free listen port to the echo server.
            2. Connect to the listen port, send b"remapped" and read until EOF.
        Expected results:
            - The echoed bytes are received via the remapped listen port.
        """
        # Arrange
        listen_port = _free_port()
        running_forwarder([("127.0.0.1", listen_port, forward_target_server)])

        # Act
        received = _connect_send_and_recv(listen_port, b"remapped")

        # Assert
        assert received == b"remapped"

    def test_closes_client_cleanly_when_target_unreachable(self, running_forwarder):
        """The client is closed without data when the target is not listening.

        Pre-conditions:
            - No process listens on the target port.
        Steps:
            1. Start a forwarder whose target is the unused port.
            2. Connect to the listen port, send b"anything" and read until EOF.
        Expected results:
            - The connection is closed cleanly and no bytes are received.
        """
        # Arrange
        unreachable_port = _free_port()  # nothing listening here
        listen_port = _free_port()
        running_forwarder([("127.0.0.1", listen_port, unreachable_port)])

        # Act
        received = _connect_send_and_recv(listen_port, b"anything")

        # Assert
        assert received == b""


class TestPortForwardHalfClose:
    def test_client_writes_still_reach_target_after_target_half_closes(
        self, running_forwarder
    ):
        """A target that half-closes after a banner still receives later client data.

        Pre-conditions:
            - A target reads a chunk, sends a banner, calls shutdown(SHUT_WR),
              then keeps reading until the client finishes.
        Steps:
            1. Start a forwarder to the target.
            2. Client sends b"first", reads the banner, then sends b"second"
               and half-closes.
            3. Client reads until EOF.
        Expected results:
            - The client sees the banner followed by EOF only after finishing.
            - The target receives b"firstsecond".
        """
        # Arrange
        target_port = _free_port()
        target_received = []
        done = threading.Event()

        def target():
            with socket.socket() as srv:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", target_port))
                srv.listen(5)
                while True:
                    # Skip the fixture's readiness-probe connection (sends nothing).
                    conn, _ = srv.accept()
                    conn.settimeout(5.0)
                    first = conn.recv(4096)
                    if first:
                        break
                    conn.close()
                with conn:
                    target_received.append(first)
                    conn.sendall(b"banner")
                    conn.shutdown(socket.SHUT_WR)
                    while chunk := conn.recv(4096):
                        target_received.append(chunk)
            done.set()

        threading.Thread(target=target, daemon=True).start()
        listen_port = _free_port()
        running_forwarder([("127.0.0.1", listen_port, target_port)])

        # Act
        with socket.socket() as s:
            s.settimeout(3.0)
            s.connect(("127.0.0.1", listen_port))
            s.sendall(b"first")
            banner = s.recv(4096)
            s.sendall(b"second")
            s.shutdown(socket.SHUT_WR)
            tail = s.recv(4096)
        done.wait(3.0)

        # Assert
        assert banner == b"banner"
        assert tail == b""
        assert b"".join(target_received) == b"firstsecond"
