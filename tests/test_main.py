"""Tests for wonderwall entry point (wonderwall/__main__.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from wonderwall.__main__ import main

# ─────────────────────────────────────────────
# main
# ─────────────────────────────────────────────


class TestMain:
    def test_exits_with_logged_error_when_dns_ip_missing(self, monkeypatch, caplog):
        """main() refuses to start without a DNS A-record IP and logs why.

        Pre-conditions:
            - The DNS_A_RECORD_IP environment variable is unset.
        Steps:
            1. Run main() with asyncio.run.
        Expected results:
            - SystemExit(1) is raised.
            - The error log mentions DNS_A_RECORD_IP.
        """
        # Arrange
        monkeypatch.delenv("DNS_A_RECORD_IP", raising=False)

        # Act
        with (
            patch("wonderwall.__main__.setup_logger"),
            pytest.raises(SystemExit) as exc,
        ):
            asyncio.run(main())

        # Assert
        assert exc.value.code == 1
        assert "DNS_A_RECORD_IP" in caplog.text

    def test_starts_all_services(self, monkeypatch):
        """main() starts the SNI proxy server and its two background threads.

        Pre-conditions:
            - DNS_A_RECORD_IP is set to "1.2.3.4".
            - asyncio.start_server returns a mock server whose serve_forever
              raises CancelledError.
            - threading.Thread and the logger setup are mocked.
        Steps:
            1. Run main() with asyncio.run until the mock server cancels.
        Expected results:
            - CancelledError or RuntimeError is raised out of main().
            - asyncio.start_server is called exactly once.
            - Two threads are created.
        """
        # Arrange
        monkeypatch.setenv("DNS_A_RECORD_IP", "1.2.3.4")
        mock_server = MagicMock()
        mock_server.__aenter__ = AsyncMock(return_value=mock_server)
        mock_server.__aexit__ = AsyncMock(return_value=None)
        mock_server.serve_forever = AsyncMock(side_effect=asyncio.CancelledError)

        # Act (pytest.raises wraps the call under test)
        with (
            patch(
                "asyncio.start_server", AsyncMock(return_value=mock_server)
            ) as mock_start,
            patch("threading.Thread") as mock_thread,
            patch("wonderwall.__main__.setup_logger"),
            pytest.raises((asyncio.CancelledError, RuntimeError)),
        ):
            asyncio.run(main())

        # Assert
        mock_start.assert_called_once()
        assert mock_thread.call_count == 2

    def test_raises_on_forward_port_collision_with_reserved_port(
        self, monkeypatch, caplog
    ):
        """A forward listen port clashing with a reserved port is rejected.

        Pre-conditions:
            - DNS_A_RECORD_IP is set to "1.2.3.4".
            - FORWARD_PORTS contains an entry listening on port 443, which is
              reserved for the SNI proxy.
        Steps:
            1. Run main() with asyncio.run.
        Expected results:
            - SystemExit is raised and the logged error mentions "FORWARD_PORTS listen port 443".
        """
        # Arrange
        monkeypatch.setenv("DNS_A_RECORD_IP", "1.2.3.4")
        monkeypatch.setenv("FORWARD_PORTS", "127.0.0.1:443:443")

        # Act / Assert: pytest.raises wraps the call under test.
        with (
            patch("wonderwall.__main__.setup_logger"),
            pytest.raises(SystemExit),
        ):
            asyncio.run(main())
        assert "FORWARD_PORTS listen port 443" in caplog.text

    def test_starts_configured_port_forwarders_alongside_sni_proxy(self, monkeypatch):
        """Configured port forwarders are started and served next to the SNI proxy.

        Pre-conditions:
            - DNS_A_RECORD_IP is set to "1.2.3.4".
            - FORWARD_PORTS env var has one entry (127.0.0.1:15432 -> 5432).
            - start_port_forwarders returns one mock forward server; both it
              and the SNI mock server raise CancelledError from serve_forever.
            - threading.Thread and the logger setup are mocked.
        Steps:
            1. Run main() with asyncio.run until the mock servers cancel.
        Expected results:
            - CancelledError or RuntimeError is raised out of main().
            - asyncio.start_server and start_port_forwarders are each called
              once, and two threads are created.
            - serve_forever is called once on both the SNI server and the
              forward server.
        """
        # Arrange
        monkeypatch.setenv("DNS_A_RECORD_IP", "1.2.3.4")
        monkeypatch.setenv("FORWARD_PORTS", "127.0.0.1:15432:5432")
        mock_server = MagicMock()
        mock_server.__aenter__ = AsyncMock(return_value=mock_server)
        mock_server.__aexit__ = AsyncMock(return_value=None)
        mock_server.serve_forever = AsyncMock(side_effect=asyncio.CancelledError)

        mock_forward_server = MagicMock()
        mock_forward_server.__aenter__ = AsyncMock(return_value=mock_forward_server)
        mock_forward_server.__aexit__ = AsyncMock(return_value=None)
        mock_forward_server.serve_forever = AsyncMock(
            side_effect=asyncio.CancelledError
        )

        # Act (pytest.raises wraps the call under test)
        with (
            patch(
                "wonderwall.__main__.start_port_forwarders",
                AsyncMock(return_value=[mock_forward_server]),
            ) as mock_start_forwarders,
            patch(
                "asyncio.start_server", AsyncMock(return_value=mock_server)
            ) as mock_start,
            patch("threading.Thread") as mock_thread,
            patch("wonderwall.__main__.setup_logger"),
            pytest.raises((asyncio.CancelledError, RuntimeError)),
        ):
            asyncio.run(main())

        # Assert
        mock_start.assert_called_once()
        mock_start_forwarders.assert_called_once_with([("127.0.0.1", 15432, 5432)])
        assert mock_thread.call_count == 2
        mock_server.serve_forever.assert_called_once()
        mock_forward_server.serve_forever.assert_called_once()
