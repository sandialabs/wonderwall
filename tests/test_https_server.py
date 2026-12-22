"""Tests for the running wonderwall TLS proxy server.

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import socket

import wonderwall.https_proxy as proxy_module
from tests.helpers import build_client_hello
from wonderwall.https_proxy import (
    _wildcard_to_regex,
)


def _connect_and_relay(port: int, data: bytes, timeout: float = 3.0) -> bytes:
    """Connect to port, send data, signal EOF, return everything received."""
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
# Integration: TLS proxy with real servers
# ─────────────────────────────────────────────


class TestTlsProxy:
    def test_proxy_relays_client_hello(self, proxy_server):
        """Bytes sent through the proxy are forwarded to upstream and echoed back.

        Pre-conditions:
            - The proxy_server fixture runs the proxy in front of an echo
              upstream.
            - A ClientHello for "localhost".
        Steps:
            1. Send the ClientHello to the proxy port, signal EOF and read
               everything back.
        Expected results:
            - The received bytes equal the ClientHello sent.
        """
        # Arrange
        hello = build_client_hello("localhost")

        # Act
        received = _connect_and_relay(proxy_server.proxy_port, hello)

        # Assert
        assert received == hello

    def test_proxy_closes_on_no_sni(self, proxy_server):
        """Non-TLS data with no SNI causes the proxy to close the connection.

        Pre-conditions:
            - The proxy_server fixture is running.
            - Payload is b"not tls data at all".
        Steps:
            1. Send the payload to the proxy port and read the response.
        Expected results:
            - Nothing is received (b"").
        """
        # Arrange
        payload = b"not tls data at all"

        # Act
        received = _connect_and_relay(proxy_server.proxy_port, payload)

        # Assert
        assert received == b""

    def test_proxy_closes_on_static_host(self, proxy_server, monkeypatch):
        """SNI hostname matching STATIC_DOMAIN causes the proxy to close the connection.

        Pre-conditions:
            - The proxy_server fixture is running.
            - STATIC_DOMAIN is set to "localhost" via monkeypatch.
            - A ClientHello for "localhost".
        Steps:
            1. Send the ClientHello to the proxy port and read the response.
        Expected results:
            - Nothing is received (b"").
        """
        # Arrange
        monkeypatch.setattr(proxy_module, "STATIC_DOMAIN", "localhost")
        hello = build_client_hello("localhost")

        # Act
        received = _connect_and_relay(proxy_server.proxy_port, hello)

        # Assert
        assert received == b""

    def test_proxy_closes_on_disallowed_host(self, proxy_server, monkeypatch):
        """SNI hostname not in ALLOWED_HOSTS causes the proxy to close the connection.

        Pre-conditions:
            - The proxy_server fixture is running.
            - ALLOWED_HOSTS matches only "other.com" (via monkeypatch).
            - A ClientHello for "localhost".
        Steps:
            1. Send the ClientHello to the proxy port and read the response.
        Expected results:
            - Nothing is received (b"").
        """
        # Arrange
        monkeypatch.setattr(
            proxy_module, "ALLOWED_HOSTS", [_wildcard_to_regex("other.com")]
        )
        hello = build_client_hello("localhost")

        # Act
        received = _connect_and_relay(proxy_server.proxy_port, hello)

        # Assert
        assert received == b""
