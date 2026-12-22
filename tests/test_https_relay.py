"""Tests for the wonderwall TLS proxy byte relay (relay).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

from wonderwall.https_proxy import (
    relay,
)

# ─────────────────────────────────────────────
# relay
# ─────────────────────────────────────────────


class TestRelay:
    def test_forwards_data_to_writer(self):
        """relay copies reader data to the writer and then closes it.

        Pre-conditions:
            - An asyncio StreamReader holding b"hello world" followed by EOF.
            - A mock writer with an async drain().
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - writer.write is called once with b"hello world".
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_data(b"hello world")
            reader.feed_eof()
            writer = MagicMock()
            writer.drain = AsyncMock()
            writer.close = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.write.assert_called_once_with(b"hello world")
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_forwards_multiple_chunks(self):
        """relay forwards every chunk in order before closing.

        Pre-conditions:
            - A StreamReader holding b"first " and b"second" then EOF.
            - A mock writer whose write() records each chunk.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - The concatenated written bytes equal b"first second".
            - writer.close is called once.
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
            writer.close = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            assert b"".join(received) == b"first second"
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_closes_writer_on_eof_with_no_data(self):
        """relay closes the writer on immediate EOF without writing.

        Pre-conditions:
            - A StreamReader that has only EOF fed.
            - A mock writer.
        Steps:
            1. Await relay(reader, writer).
        Expected results:
            - writer.write is never called.
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_eof()
            writer = MagicMock()
            writer.drain = AsyncMock()
            writer.close = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.write.assert_not_called()
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_closes_writer_on_read_exception(self):
        """relay closes the writer when reading raises.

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
            writer.close = MagicMock()

            # Act
            await relay(reader, writer)

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_still_closes_writer_if_close_raises(self):
        """relay must not propagate exceptions raised by writer.close().

        Pre-conditions:
            - A StreamReader with only EOF.
            - A mock writer whose close() raises OSError.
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
            writer.close = MagicMock(side_effect=OSError("already closed"))

            # Act
            # Should complete without raising
            await relay(reader, writer)

            # Assert: reaching this point without an exception is the check.

        asyncio.run(_test())
