"""Tests for the wonderwall TLS proxy byte relay (relay).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
import contextlib
import fcntl
import logging
import socket
import struct
import sys
import termios
from unittest.mock import AsyncMock, MagicMock

import pytest

from tests.helpers import build_client_hello, make_config
from wonderwall.https_proxy import (
    handle_tls,
    relay,
)
from wonderwall.port_forward import _handle_forward_connection

# ─────────────────────────────────────────────
# relay
# ─────────────────────────────────────────────


class TestRelay:
    def test_forwards_data_to_writer(self):
        """relay copies reader data to the writer and then half-closes it.

        Pre-conditions:
            - An asyncio StreamReader holding b"hello world" followed by EOF.
            - A mock writer with an async drain().
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - writer.write is called once with b"hello world".
            - writer.write_eof is called once and writer.close is never called.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_data(b"hello world")
            reader.feed_eof()
            writer = MagicMock()
            writer.drain = AsyncMock()
            writer.write_eof = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.write.assert_called_once_with(b"hello world")
            writer.write_eof.assert_called_once()
            writer.close.assert_not_called()

        asyncio.run(_test())

    def test_forwards_multiple_chunks(self):
        """relay forwards every chunk in order before half-closing.

        Pre-conditions:
            - A StreamReader holding b"first " and b"second" then EOF.
            - A mock writer whose write() records each chunk.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - The concatenated written bytes equal b"first second".
            - writer.write_eof is called once and writer.close is never called.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_data(b"first ")
            reader.feed_data(b"second")
            reader.feed_eof()
            received = []
            writer = MagicMock()
            writer.write = MagicMock(side_effect=received.append)
            writer.drain = AsyncMock()
            writer.write_eof = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            assert b"".join(received) == b"first second"
            writer.write_eof.assert_called_once()
            writer.close.assert_not_called()

        asyncio.run(_test())

    def test_half_closes_writer_on_eof_with_no_data(self):
        """relay half-closes the writer on immediate EOF without writing.

        Pre-conditions:
            - A StreamReader that has only EOF fed.
            - A mock writer.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - writer.write is never called.
            - writer.write_eof is called once and writer.close is never called.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_eof()
            writer = MagicMock()
            writer.drain = AsyncMock()
            writer.write_eof = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.write.assert_not_called()
            writer.write_eof.assert_called_once()
            writer.close.assert_not_called()

        asyncio.run(_test())

    def test_closes_writer_on_read_exception(self):
        """relay closes the writer when reading raises to unblock the other direction.

        Pre-conditions:
            - A mock reader whose read() raises ConnectionResetError.
            - A mock writer.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - relay returns without raising.
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader = MagicMock()
            reader.read = AsyncMock(side_effect=ConnectionResetError("peer reset"))
            writer = MagicMock()
            writer.write_eof = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.write_eof.assert_called_once()
            writer.close.assert_called_once()

        asyncio.run(_test())

    @pytest.mark.parametrize(
        ("error", "level"),
        [
            (ConnectionResetError("peer reset"), logging.INFO),
            (BrokenPipeError("broken pipe"), logging.INFO),
            (OSError("something else"), logging.WARNING),
        ],
    )
    def test_read_error_log_level(self, caplog, error, level):
        """A routine peer reset is logged at INFO; other read errors at WARNING.

        Pre-conditions:
            - A mock reader whose read() raises the parametrized error.
            - A mock writer.
        Steps:
            1. Await relay(reader, writer, label="L: ").
        Expected results:
            - Exactly one record at the expected level; a reset reads "upstream closed
              the connection (...)", other errors keep "Relay read error: ...".
        """

        async def _test():
            # Arrange
            reader = MagicMock()
            reader.read = AsyncMock(side_effect=error)
            writer = MagicMock()

            # Act
            with caplog.at_level(logging.DEBUG, logger="wonderwall.https_proxy"):
                await relay(reader, writer, label="L: ")

            # Assert
            records = [r for r in caplog.records if r.name == "wonderwall.https_proxy"]
            assert [r.levelno for r in records] == [level]
            if level == logging.INFO:
                assert "L: upstream closed the connection (" in records[0].message
                assert type(error).__name__ in records[0].message
            else:
                assert "L: Relay read error: something else" in records[0].message

        asyncio.run(_test())

    def test_write_reset_logged_at_info(self, caplog):
        """A reset on the writer side is logged at INFO, not WARNING.

        Pre-conditions:
            - A reader that yields data once.
            - A writer whose drain() raises ConnectionResetError.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - One INFO record "client closed the connection (...)"; writer is closed.
        """

        async def _test():
            # Arrange
            reader = MagicMock()
            reader.read = AsyncMock(return_value=b"data")
            writer = MagicMock()
            writer.drain = AsyncMock(side_effect=ConnectionResetError("reset"))

            # Act
            with caplog.at_level(logging.DEBUG, logger="wonderwall.https_proxy"):
                await relay(reader, writer)

            # Assert
            records = [r for r in caplog.records if r.name == "wonderwall.https_proxy"]
            assert [r.levelno for r in records] == [logging.INFO]
            assert "client closed the connection (ConnectionResetError" in (
                records[0].message
            )
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_swallows_write_eof_oserror(self):
        """relay must not propagate exceptions raised by writer.write_eof().

        Pre-conditions:
            - A StreamReader with only EOF.
            - A mock writer whose write_eof() raises OSError.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - relay completes without raising.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_eof()
            writer = MagicMock()
            writer.drain = AsyncMock()
            writer.write_eof = MagicMock(side_effect=OSError("already closed"))

            # Act
            # Should complete without raising
            await relay(reader, writer)

            # Assert: reaching this point without an exception is the check.

        asyncio.run(_test())

    def test_forwards_buffered_data_before_reader_error(self):
        """relay forwards bytes already received before the reader's error.

        When the peer sends data and then resets, the StreamReader holds the data
        *and* the exception. StreamReader.read() raises as soon as an exception is
        set, even if data is still buffered, so a relay that only calls read() drops
        that buffered data instead of making a best effort to deliver it.

        Pre-conditions:
            - A StreamReader with b"tail" buffered and a ConnectionResetError set.
            - A mock writer with an async drain().
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - b"tail" is written to the writer before it is closed.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_data(b"tail")
            reader.set_exception(ConnectionResetError("peer reset"))
            received = []
            writer = MagicMock()
            writer.write = MagicMock(side_effect=received.append)
            writer.drain = AsyncMock()

            # Act
            await relay(reader, writer)

            # Assert
            assert b"".join(received) == b"tail", (
                "Data buffered before the reset was dropped"
            )

        asyncio.run(_test())


def test_target_reset_finishes_forwarder_while_client_is_idle():
    """A target reset should finish the forwarder without waiting for client EOF.

    Pre-conditions:
        - A real TCP target resets its connection after receiving initial data.
        - The client keeps its write side open after receiving EOF.
    Steps:
        1. Send initial data through the port forwarder.
        2. Read EOF caused by the target reset, then leave the client idle.
        3. Wait briefly for the forwarding handler to finish.
    Expected results:
        - The forwarding handler finishes before the client closes.
    """

    async def run():
        # Arrange
        handlers = []

        async def target(reader, writer):
            await reader.read(4096)
            writer.get_extra_info("socket").setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
            writer.transport.abort()

        async with await asyncio.start_server(target, "127.0.0.1", 0) as server:
            target_port = server.sockets[0].getsockname()[1]

            async def forward(reader, writer):
                handlers.append(asyncio.current_task())
                await _handle_forward_connection(
                    "127.0.0.1", 0, target_port, reader, writer
                )

            async with await asyncio.start_server(forward, "127.0.0.1", 0) as proxy:
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", proxy.sockets[0].getsockname()[1]
                )
                try:
                    # Act
                    writer.write(b"first")
                    await writer.drain()
                    eof = await asyncio.wait_for(reader.read(), timeout=2)
                    _, pending = await asyncio.wait(handlers, timeout=0.5)

                    # Assert
                    assert eof == b""
                    assert not pending, (
                        "Forwarding handler is still waiting for the idle client "
                        "after the target reset"
                    )
                finally:
                    writer.close()
                    await writer.wait_closed()
                    await asyncio.wait_for(asyncio.gather(*handlers), timeout=2)

    asyncio.run(run())


# ─────────────────────────────────────────────
# relay connection lifecycle (through handle_tls over real sockets)
# ─────────────────────────────────────────────

_SNI = "127.0.0.1"  # an IPv4 literal is a valid SNI here and avoids ::1 vs 127.0.0.1
_HANDLER_DEADLINE = 1.0  # how long a torn-down connection may take to be released


def _reset(writer: asyncio.StreamWriter) -> None:
    """Abort a connection with a TCP RST (SO_LINGER 0) instead of a FIN."""
    writer.get_extra_info("socket").setsockopt(
        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
    )
    writer.transport.abort()


def _unacked_bytes(writer: asyncio.StreamWriter) -> int:
    """Bytes written by this side that the peer has not received (Linux only).

    Counts both asyncio's own write buffer and the kernel send queue (SIOCOUTQ,
    which for TCP is everything not yet ACKed by the peer).
    """
    outq = fcntl.ioctl(
        writer.get_extra_info("socket").fileno(),
        termios.TIOCOUTQ,
        struct.pack("i", 0),
    )
    return writer.transport.get_write_buffer_size() + struct.unpack("i", outq)[0]


async def _read_until_closed(reader: asyncio.StreamReader) -> bytes:
    """Read everything until EOF or a connection error; return what arrived."""
    chunks = []
    with contextlib.suppress(ConnectionError):
        while chunk := await reader.read(65536):
            chunks.append(chunk)
    return b"".join(chunks)


@contextlib.asynccontextmanager
async def _tls_proxy(upstream_handler, client_sndbuf: int | None = None):
    """Run handle_tls in front of a real upstream; yield (proxy_port, handler_tasks).

    ``client_sndbuf`` shrinks the kernel send buffer of the proxy's client-facing
    socket, so a client that stops reading puts the proxy under backpressure
    quickly instead of after megabytes of loopback buffering.

    handler_tasks collects the handle_tls task of every accepted client so a test
    can check that the proxy released the connection. On exit any still-running
    handler is cancelled and every socket is aborted, so a leak shows up as a
    failed assertion rather than a hung test.
    """
    upstream = await asyncio.start_server(upstream_handler, "127.0.0.1", 0)
    config = make_config(
        upstream_port=upstream.sockets[0].getsockname()[1],
        allowed_hosts=None,
        static_domain="",
    )
    handlers: list[asyncio.Task] = []

    async def handle(reader, writer):
        handlers.append(asyncio.current_task())
        if client_sndbuf is not None:
            writer.get_extra_info("socket").setsockopt(
                socket.SOL_SOCKET, socket.SO_SNDBUF, client_sndbuf
            )
        await handle_tls(config, reader, writer)

    proxy = await asyncio.start_server(handle, "127.0.0.1", 0)
    try:
        yield proxy.sockets[0].getsockname()[1], handlers
    finally:
        for task in handlers:
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
        for server in (proxy, upstream):
            server.close()
            server.abort_clients()
            await asyncio.wait_for(server.wait_closed(), timeout=2)


async def _connect(port: int, rcvbuf: int | None = None):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if rcvbuf is not None:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    sock.setblocking(False)
    await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", port))
    reader, writer = await asyncio.open_connection(sock=sock)
    writer.write(build_client_hello(_SNI))
    await writer.drain()
    return reader, writer


async def _handlers_pending(handlers, timeout=_HANDLER_DEADLINE):
    _, pending = await asyncio.wait(handlers, timeout=timeout)
    return pending


class TestRelayConnectionLifecycle:
    def test_client_half_close_delivers_request_and_full_response(self):
        """A graceful exchange delivers every byte both ways and releases the connection.

        Pre-conditions:
            - An upstream that reads the whole request until EOF, then sends a
              1 MiB response and closes.
        Steps:
            1. Client sends a ClientHello plus a 256 KiB body, then half-closes.
            2. Client reads the response until EOF, then closes.
        Expected results:
            - The upstream receives the ClientHello and body intact, followed by EOF.
            - The client receives the full 1 MiB response, followed by EOF.
            - The handle_tls handler finishes.
        """

        async def _test():
            # Arrange
            body = bytes(range(256)) * 1024
            response = b"R" * (1 << 20)
            upstream_received = asyncio.get_running_loop().create_future()

            async def upstream(reader, writer):
                upstream_received.set_result(await reader.read())
                writer.write(response)
                await writer.drain()
                writer.close()

            async with _tls_proxy(upstream) as (port, handlers):
                # Act
                reader, writer = await _connect(port)
                writer.write(body)
                await writer.drain()
                writer.write_eof()
                got = await asyncio.wait_for(_read_until_closed(reader), timeout=5)
                writer.close()
                pending = await _handlers_pending(handlers)

                # Assert
                assert upstream_received.result() == build_client_hello(_SNI) + body
                assert got == response
                assert not pending, "handle_tls did not finish after a clean close"

        asyncio.run(_test())

    def test_upstream_close_flushes_large_response_to_slow_client(self):
        """An upstream that closes right after a large write still has it all delivered.

        Pre-conditions:
            - An upstream that sends 4 MiB as soon as it connects, then closes
              immediately.
            - A client that does not read for a while, so the proxy is under
              backpressure when the upstream's FIN arrives.
        Steps:
            1. Client sends a ClientHello and waits 0.3s without reading.
            2. Client reads until EOF, then closes.
        Expected results:
            - The client receives all 4 MiB, followed by EOF.
            - The handle_tls handler finishes.
        """

        async def _test():
            # Arrange
            response = bytes(range(256)) * (1 << 14)

            async def upstream(reader, writer):
                await reader.read(4096)
                writer.write(response)
                await writer.drain()
                writer.close()

            async with _tls_proxy(upstream) as (port, handlers):
                # Act
                reader, writer = await _connect(port)
                await asyncio.sleep(0.3)
                got = await asyncio.wait_for(_read_until_closed(reader), timeout=5)
                writer.close()
                pending = await _handlers_pending(handlers)

                # Assert
                assert len(got) == len(response)
                assert got == response
                assert not pending, "handle_tls did not finish after a clean close"

        asyncio.run(_test())

    def test_client_reset_releases_idle_upstream(self):
        """A client reset tears down the upstream instead of waiting for it.

        A reset (RST) means the client is gone for good; nothing the upstream sends
        can be delivered. The proxy must close the upstream connection and finish,
        even if the upstream is idle and would never close by itself (for example
        a server that ignores read EOF, or one that is holding the connection open
        on purpose).

        Pre-conditions:
            - An upstream that reads until EOF/error but never closes its side.
        Steps:
            1. Client sends a ClientHello and waits until the upstream has it.
            2. Client aborts the connection with a TCP RST.
            3. Wait up to 1s for the handle_tls handler.
        Expected results:
            - The upstream sees its read side end.
            - The handle_tls handler finishes (and so closes the upstream) without
              waiting for the upstream to close first.
        """

        async def _test():
            # Arrange
            loop = asyncio.get_running_loop()
            upstream_got_hello = loop.create_future()
            upstream_read_ended = asyncio.Event()

            async def upstream(reader, writer):
                upstream_got_hello.set_result(await reader.read(4096))
                with contextlib.suppress(ConnectionError):
                    while await reader.read(4096):
                        pass
                upstream_read_ended.set()
                await asyncio.Event().wait()  # idle forever, never close

            async with _tls_proxy(upstream) as (port, handlers):
                _, writer = await _connect(port)
                await asyncio.wait_for(upstream_got_hello, timeout=2)

                # Act
                _reset(writer)
                pending = await _handlers_pending(handlers)

                # Assert
                assert upstream_read_ended.is_set()
                assert not pending, (
                    "handle_tls is still holding the upstream connection open after "
                    "the client reset (connection leak)"
                )

        asyncio.run(_test())

    def test_upstream_reset_releases_idle_client(self):
        """An upstream reset tears down the client side instead of waiting for it.

        Pre-conditions:
            - An upstream that resets the connection once it has the ClientHello.
            - A client that never closes its write side on its own.
        Steps:
            1. Client sends a ClientHello.
            2. Client reads until the connection ends, then stays idle.
            3. Wait up to 1s for the handle_tls handler.
        Expected results:
            - The client's read side ends.
            - The handle_tls handler finishes before the client closes.
        """

        async def _test():
            # Arrange
            async def upstream(reader, writer):
                await reader.read(4096)
                _reset(writer)

            async with _tls_proxy(upstream) as (port, handlers):
                reader, writer = await _connect(port)

                # Act
                got = await asyncio.wait_for(_read_until_closed(reader), timeout=2)
                pending = await _handlers_pending(handlers)

                # Assert
                assert got == b""
                assert not pending, (
                    "handle_tls is still waiting on the idle client after the "
                    "upstream reset (connection leak)"
                )
                writer.close()

        asyncio.run(_test())

    def test_client_reset_while_upstream_streams_releases_upstream(self):
        """A client reset during a download tears down the streaming upstream.

        Pre-conditions:
            - An upstream that writes data continuously until its writes fail.
        Steps:
            1. Client sends a ClientHello and reads some of the stream.
            2. Client aborts the connection with a TCP RST.
            3. Wait up to 1s for the handle_tls handler and the upstream.
        Expected results:
            - The upstream's writes fail (the proxy closed the upstream connection).
            - The handle_tls handler finishes.
        """

        async def _test():
            # Arrange
            upstream_write_failed = asyncio.Event()

            async def upstream(reader, writer):
                await reader.read(4096)
                try:
                    while True:
                        writer.write(b"x" * 65536)
                        await writer.drain()
                except ConnectionError:
                    upstream_write_failed.set()

            async with _tls_proxy(upstream) as (port, handlers):
                reader, writer = await _connect(port)
                await asyncio.wait_for(reader.readexactly(65536), timeout=2)

                # Act
                _reset(writer)
                pending = await _handlers_pending(handlers)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(upstream_write_failed.wait(), timeout=1)

                # Assert
                assert not pending, "handle_tls did not finish after the client reset"
                assert upstream_write_failed.is_set(), (
                    "upstream is still streaming into a connection nobody reads"
                )

        asyncio.run(_test())

    @pytest.mark.skipif(sys.platform != "linux", reason="needs Linux SIOCOUTQ")
    def test_upstream_reset_delivers_data_already_received(self):
        """Data the proxy already received before an upstream reset reaches the client.

        The upstream sends a payload to a slow client and then resets. Every byte
        the proxy's socket ACKed before the reset is in wonderwall's hands and
        should be forwarded (best effort) before the client connection is closed.

        The client-side socket buffers are kept small so that, when the reset
        arrives, relay is blocked in drain() and part of the payload is sitting in
        the upstream StreamReader rather than in the kernel. That is the state a
        slow client on a real network produces.

        Pre-conditions:
            - The proxy's client-facing SO_SNDBUF and the client's SO_RCVBUF are
              both 4 KiB.
            - An upstream that sends 512 KiB, waits 0.5s (so the proxy is under
              backpressure from the non-reading client), records how many bytes
              the proxy has ACKed, then resets.
            - A client that does not read until after the reset.
        Steps:
            1. Client sends a ClientHello and waits for the upstream to reset.
            2. Client reads until the connection ends.
        Expected results:
            - The client receives exactly the bytes the proxy ACKed, in order.
        """

        async def _test():
            # Arrange
            payload = bytes(range(256)) * 2048
            delivered = asyncio.get_running_loop().create_future()

            async def upstream(reader, writer):
                await reader.read(4096)
                writer.write(payload)
                await asyncio.sleep(0.5)
                delivered.set_result(len(payload) - _unacked_bytes(writer))
                _reset(writer)

            async with _tls_proxy(upstream, client_sndbuf=4096) as (port, _):
                reader, writer = await _connect(port, rcvbuf=4096)

                # Act
                acked = await asyncio.wait_for(delivered, timeout=3)
                got = await asyncio.wait_for(_read_until_closed(reader), timeout=5)
                writer.close()

                # Assert
                assert acked > 0
                assert len(got) == acked, (
                    f"client received {len(got)} of the {acked} bytes the proxy "
                    "had already received from the upstream before the reset"
                )
                assert got == payload[:acked]

        asyncio.run(_test())


def test_client_reset_releases_idle_forward_target():
    """A client reset tears down the port-forward target instead of waiting for it.

    Pre-conditions:
        - A real TCP target that reads until EOF/error but never closes its side.
    Steps:
        1. Send initial data through the port forwarder and wait for the target.
        2. Abort the client connection with a TCP RST.
        3. Wait up to 1s for the forwarding handler.
    Expected results:
        - The forwarding handler finishes (and so closes the target connection)
          without waiting for the target to close first.
    """

    async def run():
        # Arrange
        handlers = []
        target_got_data = asyncio.Event()
        target_writers = []

        async def target(reader, writer):
            target_writers.append(writer)
            await reader.read(4096)
            target_got_data.set()
            with contextlib.suppress(ConnectionError):
                while await reader.read(4096):
                    pass
            await asyncio.Event().wait()  # idle forever, never close

        async with await asyncio.start_server(target, "127.0.0.1", 0) as server:
            target_port = server.sockets[0].getsockname()[1]

            async def forward(reader, writer):
                handlers.append(asyncio.current_task())
                await _handle_forward_connection(
                    "127.0.0.1", 0, target_port, reader, writer
                )

            async with await asyncio.start_server(forward, "127.0.0.1", 0) as proxy:
                _, writer = await asyncio.open_connection(
                    "127.0.0.1", proxy.sockets[0].getsockname()[1]
                )
                try:
                    writer.write(b"first")
                    await writer.drain()
                    await asyncio.wait_for(target_got_data.wait(), timeout=2)

                    # Act
                    _reset(writer)
                    pending = await _handlers_pending(handlers)

                    # Assert
                    assert not pending, (
                        "Forwarding handler is still holding the target open after "
                        "the client reset (connection leak)"
                    )
                finally:
                    for task in handlers:
                        task.cancel()
                    await asyncio.gather(*handlers, return_exceptions=True)
                    proxy.abort_clients()
                    server.abort_clients()

    asyncio.run(run())
