"""Tests for the wonderwall TLS connection handler (handle_tls).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
import functools
import socket
import ssl
from unittest.mock import AsyncMock, MagicMock, patch

import wonderwall.https_proxy as proxy_module
from tests.helpers import build_client_hello, make_config
from wonderwall import proxy_config
from wonderwall.https_proxy import handle_tls
from wonderwall.support.host_patterns import parse_allowed_hosts

# ─────────────────────────────────────────────
# handle_tls
# ─────────────────────────────────────────────


class TestHandleTls:
    @staticmethod
    def _make_client(data: bytes):
        """Return a (reader, writer) pair pre-loaded with data. Must be called inside an event loop."""
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        writer = MagicMock()
        writer.get_extra_info = MagicMock(return_value=("127.0.0.1", 12345))
        writer.close = MagicMock()
        writer.drain = AsyncMock()
        writer.write = MagicMock()
        return reader, writer

    @staticmethod
    def _upstream_pair():
        upstream_r = asyncio.StreamReader()
        upstream_r.feed_eof()
        upstream_w = MagicMock()
        upstream_w.drain = AsyncMock()
        upstream_w.close = MagicMock()
        upstream_w.write = MagicMock()
        return upstream_r, upstream_w

    def test_reads_client_hello_larger_than_512_bytes(self):
        """handle_tls reads a ClientHello that exceeds one 512-byte read.

        Pre-conditions:
            - A ClientHello for "big.example.com" padded to more than 512
              bytes, available from the client reader.
            - proxy_config.open_upstream_connection is mocked to raise
              ConnectionRefusedError.
            - A default Config from make_config().
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_upstream_connection is awaited once with
              (config, "big.example.com", config.upstream_port), proving the
              full SNI was read.
        """

        async def _test():
            # Arrange
            hello = build_client_hello("big.example.com", padding=1000)
            assert len(hello) > 512
            reader, writer = self._make_client(hello)
            mock_open = AsyncMock(side_effect=ConnectionRefusedError("stop here"))
            config = make_config(static_domain="")

            # Act
            with patch.object(proxy_config, "open_upstream_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_awaited_once_with(
                config, "big.example.com", config.upstream_port
            )

        asyncio.run(_test())

    def test_reads_client_hello_split_across_segments(self):
        """handle_tls reassembles a ClientHello that arrives in two segments.

        Pre-conditions:
            - A ClientHello for "split.example.com" (padding=300).
            - The reader is fed the first part (ending inside the SNI name),
              then the remainder 50 ms later, followed by EOF.
            - open_upstream_connection is mocked to raise ConnectionRefusedError.
            - A default Config from make_config().
        Steps:
            1. Run handle_tls(config, ...) concurrently with the feeder coroutine.
        Expected results:
            - open_upstream_connection is awaited once with
              (config, "split.example.com", config.upstream_port).
        """

        async def _test():
            # Arrange
            hello = build_client_hello("split.example.com", padding=300)
            reader = asyncio.StreamReader()
            writer = MagicMock()
            writer.get_extra_info = MagicMock(return_value=("127.0.0.1", 12345))
            writer.drain = AsyncMock()
            mock_open = AsyncMock(side_effect=ConnectionRefusedError("stop here"))
            config = make_config(static_domain="")

            async def feed():
                # First segment ends inside the SNI name; the rest arrives later.
                cut = hello.index(b"split.example.com") + 5
                reader.feed_data(hello[:cut])
                await asyncio.sleep(0.05)
                reader.feed_data(hello[cut:])
                reader.feed_eof()

            # Act
            with patch.object(proxy_config, "open_upstream_connection", mock_open):
                await asyncio.gather(handle_tls(config, reader, writer), feed())

            # Assert
            mock_open.assert_awaited_once_with(
                config, "split.example.com", config.upstream_port
            )

        asyncio.run(_test())

    def test_closes_when_client_hello_never_completes(self):
        """handle_tls times out and closes if the ClientHello never completes.

        Pre-conditions:
            - The reader holds only the first 20 bytes of a ClientHello and
              never receives EOF.
            - config.client_hello_timeout is 0.1 s.
            - open_upstream_connection is mocked.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_upstream_connection is never awaited.
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            hello = build_client_hello("slow.example.com")
            reader = asyncio.StreamReader()
            reader.feed_data(hello[:20])  # never completed, no EOF
            writer = MagicMock()
            writer.get_extra_info = MagicMock(return_value=("127.0.0.1", 12345))
            mock_open = AsyncMock()
            config = make_config(static_domain="", client_hello_timeout=0.1)

            # Act
            with patch.object(proxy_config, "open_upstream_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_not_awaited()
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_closes_when_record_length_exceeds_limit(self):
        """handle_tls closes when the TLS record length exceeds the maximum.

        Pre-conditions:
            - A ClientHello whose record-length field is set to
              MAX_CLIENT_HELLO_BYTES + 1.
            - open_upstream_connection is mocked.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_upstream_connection is never awaited.
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            hello = bytearray(build_client_hello("big.example.com"))
            hello[3:5] = (proxy_module.MAX_CLIENT_HELLO_BYTES + 1).to_bytes(2, "big")
            reader, writer = self._make_client(bytes(hello))
            mock_open = AsyncMock()
            config = make_config(static_domain="")

            # Act
            with patch.object(proxy_config, "open_upstream_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_not_awaited()
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_closes_when_no_sni(self):
        """handle_tls closes the client connection when no SNI can be found.

        Pre-conditions:
            - The client sends 100 zero bytes (not a ClientHello).
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(b"\x00" * 100)
            config = make_config()

            # Act
            await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_closes_for_static_host(self):
        """handle_tls closes connections whose SNI is the static domain.

        Pre-conditions:
            - A ClientHello for "mystatic.local".
            - config.static_domain is "mystatic.local".
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(build_client_hello("mystatic.local"))
            config = make_config(static_domain="mystatic.local")

            # Act
            await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_forged_sni_is_closed_and_logged_on_one_line(self, caplog):
        """A forged SNI with embedded CRLF is rejected and cannot split logs.

        Pre-conditions:
            - A ClientHello whose SNI is "evil.com" + CRLF + a forged log line.
            - config.allowed_hosts is restricted to "good.com".
            - caplog captures INFO-level records.
        Steps:
            1. Await handle_tls(config, reader, writer) while capturing logs.
        Expected results:
            - writer.close is called once.
            - At least one record is logged.
            - No log message contains "\\n" or "\\r".
        """

        async def _test():
            # Arrange
            sni = "evil.com\r\n2026-10-16 00:00:00,000 INFO wonderwall: [deadbeef] -> good.com"
            reader, writer = self._make_client(build_client_hello(sni))
            config = make_config(
                static_domain="", allowed_hosts=parse_allowed_hosts("good.com")
            )

            # Act
            with caplog.at_level("INFO"):
                await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())
        # Assert
        assert caplog.records
        for record in caplog.records:
            assert "\n" not in record.getMessage() and "\r" not in record.getMessage()

    def test_closes_for_disallowed_host(self):
        """handle_tls closes connections to hosts not in ALLOWED_HOSTS.

        Pre-conditions:
            - A ClientHello for "evil.com".
            - config.allowed_hosts matches only "good.com".
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(build_client_hello("evil.com"))
            config = make_config(
                static_domain="", allowed_hosts=parse_allowed_hosts("good.com")
            )

            # Act
            await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_allows_any_host_when_allowed_hosts_is_none(self):
        """With ALLOWED_HOSTS unset, any host is forwarded upstream.

        Pre-conditions:
            - A ClientHello for "anything.com".
            - config.allowed_hosts is None, static_domain is "" and proxy_url is None.
            - asyncio.open_connection is patched to raise ConnectionRefusedError.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_connection is called once with
              ("anything.com", config.upstream_port), i.e. the host was not blocked.
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(build_client_hello("anything.com"))
            mock_open = AsyncMock(
                side_effect=ConnectionRefusedError("no upstream in test")
            )
            config = make_config(allowed_hosts=None, static_domain="", proxy_url=None)

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            # Connection was attempted (not blocked by host filtering)
            mock_open.assert_called_once_with("anything.com", config.upstream_port)

        asyncio.run(_test())

    def test_proxies_host_in_allowed_list(self):
        """A host matching ALLOWED_HOSTS is forwarded upstream.

        Pre-conditions:
            - A ClientHello for "good.com".
            - config.allowed_hosts matches "good.com", static_domain is "" and
              proxy_url is None.
            - asyncio.open_connection is patched to raise ConnectionRefusedError.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_connection is called once with ("good.com", config.upstream_port).
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(build_client_hello("good.com"))
            mock_open = AsyncMock(
                side_effect=ConnectionRefusedError("no upstream in test")
            )
            config = make_config(
                allowed_hosts=parse_allowed_hosts("good.com"),
                static_domain="",
                proxy_url=None,
            )

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_called_once_with("good.com", config.upstream_port)

        asyncio.run(_test())

    def test_closes_when_upstream_connection_fails(self):
        """handle_tls closes the client when the upstream connection fails.

        Pre-conditions:
            - A ClientHello for "unreachable.com".
            - config.allowed_hosts is None and static_domain is "".
            - asyncio.open_connection is patched to raise ConnectionRefusedError.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader, writer = self._make_client(build_client_hello("unreachable.com"))
            config = make_config(allowed_hosts=None, static_domain="", proxy_url=None)

            # Act
            with patch(
                "asyncio.open_connection",
                side_effect=ConnectionRefusedError("refused"),
            ):
                await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())


# ─────────────────────────────────────────────
# handle_tls — forward proxy routing
# ─────────────────────────────────────────────


class TestHandleTlsForwardProxy:
    def test_delegates_to_proxy_config_open_upstream_connection(self):
        """handle_tls opens upstream connections via proxy_config.

        Pre-conditions:
            - A ClientHello for "example.com".
            - config.allowed_hosts is None and static_domain is "".
            - wonderwall.proxy_config.open_upstream_connection is patched to
              raise ConnectionRefusedError.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_upstream_connection is called once with
              (config, "example.com", config.upstream_port).
        """

        async def _test():
            # Arrange
            reader, writer = TestHandleTls._make_client(
                build_client_hello("example.com")
            )
            mock_open = AsyncMock(
                side_effect=ConnectionRefusedError("no upstream in test")
            )
            config = make_config(allowed_hosts=None, static_domain="")

            # Act
            with patch("wonderwall.proxy_config.open_upstream_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_called_once_with(
                config, "example.com", config.upstream_port
            )

        asyncio.run(_test())

    def test_routes_through_proxy_end_to_end_when_proxy_url_set(self):
        """With config.proxy_url set, handle_tls connects to the forward proxy.

        Pre-conditions:
            - A ClientHello for "example.com".
            - A fake proxy reader answering "200 Connection established".
            - config.proxy_url is "http://fakeproxy:3128", no_proxy is empty,
              allowed_hosts is None, static_domain is "".
            - asyncio.open_connection is patched to return the fake proxy pair.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_connection is called once with ("fakeproxy", 3128).
        """

        async def _test():
            # Arrange
            reader, writer = TestHandleTls._make_client(
                build_client_hello("example.com")
            )
            proxy_reader = asyncio.StreamReader()
            proxy_reader.feed_data(b"HTTP/1.1 200 Connection established\r\n\r\n")
            proxy_reader.feed_eof()
            proxy_writer = MagicMock()
            proxy_writer.write = MagicMock()
            proxy_writer.drain = AsyncMock()
            proxy_writer.close = MagicMock()
            mock_open = AsyncMock(return_value=(proxy_reader, proxy_writer))
            config = make_config(
                allowed_hosts=None,
                static_domain="",
                proxy_url="http://fakeproxy:3128",
                no_proxy=[],
            )

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_called_once_with("fakeproxy", 3128)

        asyncio.run(_test())

    def test_bypasses_proxy_for_no_proxy_hostname_end_to_end(self):
        """A host listed in NO_PROXY is connected to directly, not via proxy.

        Pre-conditions:
            - A ClientHello for "bypassed.com".
            - config.proxy_url is "http://fakeproxy:3128" and no_proxy is
              ["bypassed.com"]; allowed_hosts is None, static_domain is "".
            - asyncio.open_connection is patched to raise ConnectionRefusedError.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - open_connection is called once with
              ("bypassed.com", config.upstream_port), not the proxy address.
        """

        async def _test():
            # Arrange
            reader, writer = TestHandleTls._make_client(
                build_client_hello("bypassed.com")
            )
            mock_open = AsyncMock(
                side_effect=ConnectionRefusedError("no upstream in test")
            )

            config = make_config(
                allowed_hosts=None,
                static_domain="",
                proxy_url="http://fakeproxy:3128",
                no_proxy=["bypassed.com"],
            )

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            mock_open.assert_called_once_with("bypassed.com", config.upstream_port)

        asyncio.run(_test())


# ─────────────────────────────────────────────
# Integration: real Squid sidecar (CI only — see conftest.real_squid_proxy)
# ─────────────────────────────────────────────


class TestHandleTlsThroughRealSquid:
    def test_relays_real_tls_traffic_through_squid_to_internet(self, real_squid_proxy):
        """Real TLS traffic is relayed through a Squid sidecar to the internet.

        Pre-conditions:
            - The real_squid_proxy fixture provides a Squid proxy URL (CI only).
            - config.proxy_url is set to it, no_proxy is empty, allowed_hosts is
              None and static_domain is "".
            - An asyncio server running handle_tls(config, ...) listens on an
              ephemeral port.
        Steps:
            1. In an executor thread, open a TLS connection to the proxy with
               server_hostname "example.com" and send an HTTP GET request.
            2. Read the response until EOF or timeout.
        Expected results:
            - The response starts with b"HTTP/1.1".
        """
        # Arrange
        config = make_config(
            proxy_url=real_squid_proxy,
            no_proxy=[],
            allowed_hosts=None,
            static_domain="",
        )

        def blocking_request(port):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with (
                socket.create_connection(("127.0.0.1", port), timeout=10) as sock,
                ctx.wrap_socket(sock, server_hostname="example.com") as tls_sock,
            ):
                tls_sock.sendall(
                    b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                )
                tls_sock.settimeout(10)
                response = b""
                try:
                    while chunk := tls_sock.recv(4096):
                        response += chunk
                except TimeoutError:
                    pass
                return response

        async def _test():
            server = await asyncio.start_server(
                functools.partial(handle_tls, config), "127.0.0.1", 0
            )
            port = server.sockets[0].getsockname()[1]
            # Act
            async with server:
                response = await asyncio.get_event_loop().run_in_executor(
                    None, blocking_request, port
                )
            # Assert
            assert response.startswith(b"HTTP/1.1")

        asyncio.run(_test())


class TestHandleTlsRejectsInjectedSni:
    """Regression tests for SNI smuggling past wildcard ALLOWED_HOSTS."""

    def test_wildcard_allowlist_does_not_pass_malformed_sni_to_proxy(self):
        """Malformed SNI values matching a wildcard pattern never reach the forward proxy.

        Pre-conditions:
            - config.allowed_hosts is parsed from "*.foo.com,pre*.foo.com",
              static_domain is "" and proxy_url is set with an empty no_proxy.
            - asyncio.open_connection is patched to record any proxy connection.
            - ClientHellos whose SNI would match the wildcard regexes if it
              were not validated as a hostname: a smuggled CONNECT target and
              a CRLF header injection.
        Steps:
            1. Await handle_tls(config, reader, writer) for each ClientHello.
        Expected results:
            - The client connection is closed.
            - No connection to the forward proxy is opened, so nothing is written
              to it.
        """
        malformed_snis = [
            "evil.com:443 HTTP/1.1 x.foo.com",
            "pre\r\nX-Injected: 1\r\nz.foo.com",
        ]

        config = make_config(
            allowed_hosts=parse_allowed_hosts("*.foo.com,pre*.foo.com"),
            static_domain="",
            proxy_url="http://fakeproxy:3128",
            no_proxy=[],
        )

        async def _test(sni):
            # Arrange
            reader, writer = TestHandleTls._make_client(build_client_hello(sni))
            mock_open = AsyncMock()

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            writer.close.assert_called_once()
            mock_open.assert_not_called()

        for sni in malformed_snis:
            # Sanity check: the allowlist alone would have accepted this value.
            assert any(p.fullmatch(sni) for p in config.allowed_hosts)
            asyncio.run(_test(sni))

    def test_wildcard_allowlist_still_tunnels_valid_host(self):
        """A well-formed host matching the wildcard is still tunnelled.

        Pre-conditions:
            - Same configuration as the test above.
            - A ClientHello for "x.foo.com" and a fake proxy answering 200.
        Steps:
            1. Await handle_tls(config, reader, writer).
        Expected results:
            - The CONNECT request written to the proxy targets "x.foo.com:443"
              and contains exactly one request line and one header line.
        """

        config = make_config(
            allowed_hosts=parse_allowed_hosts("*.foo.com,pre*.foo.com"),
            static_domain="",
            proxy_url="http://fakeproxy:3128",
            no_proxy=[],
        )

        async def _test():
            # Arrange
            reader, writer = TestHandleTls._make_client(build_client_hello("x.foo.com"))
            proxy_reader = asyncio.StreamReader()
            proxy_reader.feed_data(b"HTTP/1.1 200 Connection established\r\n\r\n")
            proxy_reader.feed_eof()
            proxy_writer = MagicMock()
            proxy_writer.drain = AsyncMock()
            mock_open = AsyncMock(return_value=(proxy_reader, proxy_writer))

            # Act
            with patch("asyncio.open_connection", mock_open):
                await handle_tls(config, reader, writer)

            # Assert
            connect = proxy_writer.write.call_args_list[0].args[0]
            assert (
                connect
                == b"CONNECT x.foo.com:443 HTTP/1.1\r\nHost: x.foo.com:443\r\n\r\n"
            )

        asyncio.run(_test())
