"""Tests for service-thread supervision (wonderwall/supervisor.py)."""

import asyncio
import logging

import pytest

from wonderwall.supervisor import start_supervised


class TestStartSupervised:
    def test_exception_is_logged_and_set_on_future(self, caplog):
        """A crashing target is logged critically and fails the returned future.

        Pre-conditions:
            - The target raises ValueError.
        Steps:
            1. Start the target with start_supervised inside a running loop.
            2. Await the returned future.
        Expected results:
            - The ValueError propagates from the future.
            - A CRITICAL record with exc_info names the service.
        """

        # Arrange
        def boom():
            raise ValueError("bad subnet")

        async def run():
            return await start_supervised(
                "DNS server", boom, asyncio.get_running_loop()
            )

        # Act
        with caplog.at_level(logging.CRITICAL), pytest.raises(ValueError):
            asyncio.run(run())

        # Assert
        record = caplog.records[0]
        assert "DNS server thread crashed" in record.getMessage()
        assert record.exc_info is not None

    def test_unexpected_return_fails_future(self):
        """A target that returns normally is treated as a failure.

        Pre-conditions:
            - The target returns immediately.
        Steps:
            1. Start it with start_supervised and await the future.
        Expected results:
            - RuntimeError mentioning the service is raised.
        """

        # Arrange
        async def run():
            return await start_supervised(
                "HTTP proxy", lambda: None, asyncio.get_running_loop()
            )

        # Act / Assert
        with pytest.raises(RuntimeError, match="HTTP proxy"):
            asyncio.run(run())
