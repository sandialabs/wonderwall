"""Comprehensive tests for TransferStats class.

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

from unittest.mock import patch

import pytest

from wonderwall.transfer_stats import TransferStats


class TestTransferStatsInitialization:
    """Test TransferStats initialization and basic properties."""

    def test_initialization_with_valid_parameters(self):
        """TransferStats initializes correctly with valid parameters.

        Pre-conditions:
            - No TransferStats instance exists yet.
        Steps:
            1. Construct TransferStats with a request id, an IPv4 address and
               a hostname.
        Expected results:
            - The identifying attributes match the constructor arguments.
            - Byte counters and last_update_bytes are zero.
            - update_interval is 5.0 seconds and update_threshold is 1 MiB.
        """
        # Arrange: nothing to set up.

        # Act
        stats = TransferStats("test1234", ("127.0.0.1", 12345), "example.com")

        # Assert
        assert stats.request_id == "test1234"
        assert stats.addr == ("127.0.0.1", 12345)
        assert stats.hostname == "example.com"
        assert stats.bytes_upstream == 0
        assert stats.bytes_downstream == 0
        assert stats.last_update_bytes == 0
        assert stats.update_interval == 5.0
        assert stats.update_threshold == 1024 * 1024

    def test_initialization_with_different_address_formats(self):
        """Initialization accepts various address formats.

        Pre-conditions:
            - No TransferStats instances exist yet.
        Steps:
            1. Construct TransferStats with an IPv4 address.
            2. Construct TransferStats with an IPv6 address.
            3. Construct TransferStats with a hostname as the address.
        Expected results:
            - Each instance stores the address tuple unchanged.
        """
        # Arrange: nothing to set up.

        # Act
        # IPv4
        stats1 = TransferStats("id1", ("192.168.1.1", 8080), "localhost")
        # IPv6
        stats2 = TransferStats("id2", ("::1", 443), "ipv6.example.com")
        # Hostname
        stats3 = TransferStats("id3", ("localhost", 80), "example.com")

        # Assert
        assert stats1.addr == ("192.168.1.1", 8080)
        assert stats2.addr == ("::1", 443)
        assert stats3.addr == ("localhost", 80)

    def test_initialization_with_empty_hostname(self):
        """Initialization with an empty hostname keeps it empty.

        Pre-conditions:
            - No TransferStats instance exists yet.
        Steps:
            1. Construct TransferStats with hostname "".
        Expected results:
            - stats.hostname is the empty string.
        """
        # Arrange: nothing to set up.

        # Act
        stats = TransferStats("id4", ("127.0.0.1", 12345), "")

        # Assert
        assert stats.hostname == ""


class TestTransferStatsByteTracking:
    """Test byte tracking functionality."""

    def test_initial_byte_counts(self):
        """A new TransferStats reports zero bytes in every accessor.

        Pre-conditions:
            - A freshly constructed TransferStats.
        Steps:
            1. Call get_total_bytes, get_upstream_bytes and
               get_downstream_bytes.
        Expected results:
            - All three return 0.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Act
        total = stats.get_total_bytes()
        upstream = stats.get_upstream_bytes()
        downstream = stats.get_downstream_bytes()

        # Assert
        assert total == 0
        assert upstream == 0
        assert downstream == 0

    def test_upstream_byte_tracking(self):
        """Upstream bytes are reflected in the upstream and total accessors.

        Pre-conditions:
            - A freshly constructed TransferStats.
        Steps:
            1. Set bytes_upstream to 1024.
            2. Read get_upstream_bytes and get_total_bytes.
        Expected results:
            - Both return 1024.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")
        stats.bytes_upstream = 1024

        # Act
        upstream = stats.get_upstream_bytes()
        total = stats.get_total_bytes()

        # Assert
        assert upstream == 1024
        assert total == 1024

    def test_downstream_byte_tracking(self):
        """Downstream bytes are reflected in the downstream and total accessors.

        Pre-conditions:
            - A freshly constructed TransferStats.
        Steps:
            1. Set bytes_downstream to 2048.
            2. Read get_downstream_bytes and get_total_bytes.
        Expected results:
            - Both return 2048.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")
        stats.bytes_downstream = 2048

        # Act
        downstream = stats.get_downstream_bytes()
        total = stats.get_total_bytes()

        # Assert
        assert downstream == 2048
        assert total == 2048

    def test_bidirectional_byte_tracking(self):
        """Bytes in both directions are tracked and summed.

        Pre-conditions:
            - A freshly constructed TransferStats.
        Steps:
            1. Set bytes_upstream to 512000 and bytes_downstream to 1024000.
            2. Read the upstream, downstream and total accessors.
        Expected results:
            - Upstream is 512000, downstream is 1024000, total is 1536000.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")
        stats.bytes_upstream = 512000  # 500KB
        stats.bytes_downstream = 1024000  # 1MB

        # Act
        upstream = stats.get_upstream_bytes()
        downstream = stats.get_downstream_bytes()
        total = stats.get_total_bytes()

        # Assert
        assert upstream == 512000
        assert downstream == 1024000
        assert total == 1536000

    def test_transfer_ratio_calculation(self):
        """The transfer ratio is upstream divided by downstream, 0.0 if no downstream.

        Pre-conditions:
            - A freshly constructed TransferStats.
        Steps:
            1. Set equal upstream/downstream bytes and read the ratio.
            2. Set more upstream than downstream and read the ratio.
            3. Set more downstream than upstream and read the ratio.
            4. Set zero downstream and read the ratio.
        Expected results:
            - Ratios are 1.0, 2.0, 0.25 and 0.0 respectively (no division
              by zero).
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Act
        # Equal transfer
        stats.bytes_upstream = 1000
        stats.bytes_downstream = 1000
        equal_ratio = stats.get_transfer_ratio()

        # More upstream
        stats.bytes_upstream = 2000
        stats.bytes_downstream = 1000
        upstream_ratio = stats.get_transfer_ratio()

        # More downstream
        stats.bytes_upstream = 500
        stats.bytes_downstream = 2000
        downstream_ratio = stats.get_transfer_ratio()

        # Zero downstream (edge case)
        stats.bytes_upstream = 100
        stats.bytes_downstream = 0
        zero_ratio = stats.get_transfer_ratio()

        # Assert
        assert equal_ratio == 1.0
        assert upstream_ratio == 2.0
        assert downstream_ratio == 0.25
        assert zero_ratio == 0.0


class TestTransferStatsLogging:
    """Test transfer logging functionality."""

    def test_log_transfer_update_below_thresholds(self):
        """No log is produced after the first call when thresholds are not met.

        Pre-conditions:
            - A fresh TransferStats with default thresholds (5s, 1 MiB).
            - asyncio.get_event_loop is patched so loop time is controllable.
        Steps:
            1. At t=1.0 with 3000 bytes, call log_transfer_update.
            2. At t=2.0 with 4000 bytes (small increase), call it again.
        Expected results:
            - The first call returns a log message.
            - The second call returns None.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        with patch("asyncio.get_event_loop") as mock_loop:
            # Act
            # First call - should log (first call with data)
            mock_loop.return_value.time.return_value = 1.0
            stats.bytes_upstream = 1000
            stats.bytes_downstream = 2000
            result1 = stats.log_transfer_update()

            # Second call - should not log (below thresholds)
            mock_loop.return_value.time.return_value = 2.0  # Only 1 second later
            stats.bytes_upstream = 1500  # Small increase
            stats.bytes_downstream = 2500  # Small increase
            result2 = stats.log_transfer_update()

            # Assert
            assert result1 is not None  # First call logs
            assert result2 is None  # Below thresholds, no log

    def test_log_transfer_update_time_threshold(self):
        """A log message is produced once the time threshold has elapsed.

        Pre-conditions:
            - A TransferStats with 1000 bytes up and 2000 bytes down (small).
            - asyncio.get_event_loop is patched so loop time is 6.0 seconds,
              over the 5s interval.
        Steps:
            1. Call log_transfer_update.
        Expected results:
            - A message is returned containing the request id, address,
              hostname, "transferred 3000 bytes", "up: 1000, down: 2000"
              and "rate:".
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Small transfer but long time
        stats.bytes_upstream = 1000
        stats.bytes_downstream = 2000

        with patch("asyncio.get_event_loop") as mock_loop:
            mock_loop.return_value.time.return_value = (
                6.0  # 6 seconds later (over 5s threshold)
            )

            # Act
            result = stats.log_transfer_update()

            # Assert
            assert result is not None
            assert "test" in result  # request_id
            assert "127.0.0.1" in result  # addr
            assert "example.com" in result  # hostname
            assert "transferred 3000 bytes" in result
            assert "up: 1000, down: 2000" in result
            assert "rate:" in result

    def test_log_transfer_update_byte_threshold(self):
        """A log message is produced once the byte threshold is exceeded.

        Pre-conditions:
            - A TransferStats with 600000 bytes up and 600000 down (1.2 MB,
              over the 1 MiB threshold).
            - asyncio.get_event_loop is patched so loop time is 1.0 second
              (under the time threshold).
        Steps:
            1. Call log_transfer_update.
        Expected results:
            - A message is returned containing "transferred 1200000 bytes".
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Large transfer in short time
        stats.bytes_upstream = 600000  # 600KB
        stats.bytes_downstream = 600000  # 600KB (total 1.2MB, over 1MB threshold)

        with patch("asyncio.get_event_loop") as mock_loop:
            mock_loop.return_value.time.return_value = 1.0  # Only 1 second later

            # Act
            result = stats.log_transfer_update()

            # Assert
            assert result is not None
            assert "transferred 1200000 bytes" in result

    def test_log_transfer_update_multiple_calls(self):
        """Repeated calls log only on first call and after the time threshold.

        Pre-conditions:
            - A fresh TransferStats with 3000 bytes transferred.
            - asyncio.get_event_loop is patched so loop time is controllable.
        Steps:
            1. Call log_transfer_update at t=1.0.
            2. Call it again at t=2.0.
            3. Call it again at t=7.0.
            4. Call it again at t=7.1.
        Expected results:
            - Calls 1 and 3 return a message; calls 2 and 4 return None.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        with patch("asyncio.get_event_loop") as mock_loop:
            # Act
            # First call - should log (first call with data)
            mock_loop.return_value.time.return_value = 1.0
            stats.bytes_upstream = 1000
            stats.bytes_downstream = 2000
            result1 = stats.log_transfer_update()

            # Second call - should not log (below thresholds)
            mock_loop.return_value.time.return_value = 2.0
            result2 = stats.log_transfer_update()

            # Third call - should log (over time threshold)
            mock_loop.return_value.time.return_value = (
                7.0  # 5 seconds after last update
            )
            result3 = stats.log_transfer_update()

            # Fourth call - should not log immediately after previous log
            mock_loop.return_value.time.return_value = 7.1
            result4 = stats.log_transfer_update()

            # Assert
            assert result1 is not None  # First call logs
            assert result2 is None
            assert result3 is not None
            assert result4 is None


class TestTransferStatsReset:
    """Test reset functionality."""

    def test_reset_clears_all_stats(self):
        """reset() clears all transfer statistics.

        Pre-conditions:
            - A TransferStats with non-zero byte counters, last_update_time
              of 5.0 and last_update_bytes of 1500.
        Steps:
            1. Call reset().
        Expected results:
            - bytes_upstream, bytes_downstream and last_update_bytes are 0.
            - last_update_time is 0.0 (the event loop's current time).
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Set some values
        stats.bytes_upstream = 1000
        stats.bytes_downstream = 2000
        stats.last_update_time = 5.0
        stats.last_update_bytes = 1500

        # Act
        stats.reset()

        # Assert
        # Verify all values are reset
        assert stats.bytes_upstream == 0
        assert stats.bytes_downstream == 0
        assert stats.last_update_bytes == 0
        # last_update_time should be set to current time (mocked)
        assert stats.last_update_time == 0.0  # Default from get_event_loop().time()

    def test_reset_preserves_configuration(self):
        """reset() preserves configuration but clears data.

        Pre-conditions:
            - A TransferStats with update_interval 10.0, update_threshold 2048
              and bytes_upstream 1000.
        Steps:
            1. Call reset().
        Expected results:
            - update_interval and update_threshold keep their custom values.
            - bytes_upstream is 0.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Modify configuration
        stats.update_interval = 10.0
        stats.update_threshold = 2048

        # Set some data
        stats.bytes_upstream = 1000

        # Act
        stats.reset()

        # Assert
        # Configuration should be preserved
        assert stats.update_interval == 10.0
        assert stats.update_threshold == 2048

        # Data should be cleared
        assert stats.bytes_upstream == 0


class TestTransferStatsEdgeCases:
    """Test edge cases and error conditions."""

    def test_zero_time_elapsed(self):
        """Logging with no elapsed time reports a zero rate.

        Pre-conditions:
            - A TransferStats with 1000 bytes up and 2000 bytes down.
            - asyncio.get_event_loop is patched so loop time is 0.0.
        Steps:
            1. Call log_transfer_update.
        Expected results:
            - A message is returned and contains "rate: 0.00 KB/s" (no
              division by zero).
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        stats.bytes_upstream = 1000
        stats.bytes_downstream = 2000

        with patch("asyncio.get_event_loop") as mock_loop:
            mock_loop.return_value.time.return_value = 0.0  # No time elapsed

            # Act
            # Should log (byte threshold met) but rate should be 0
            result = stats.log_transfer_update()

            # Assert
            assert result is not None
            assert "rate: 0.00 KB/s" in result

    def test_force_logging_parameter(self):
        """force_logging=True always logs regardless of thresholds.

        Pre-conditions:
            - A TransferStats with 100 bytes up and 200 bytes down.
            - asyncio.get_event_loop is patched so loop time is controllable.
        Steps:
            1. Call log_transfer_update at t=1.0 (first call).
            2. At t=1.1 with a small byte increase, call it normally.
            3. Call it with force_logging=True.
            4. Call it again with force_logging=True and no new data.
        Expected results:
            - Call 1 logs; call 2 returns None (below thresholds).
            - Call 3 logs with the request id, address, hostname,
              "transferred 400 bytes" and "up: 150, down: 250".
            - Call 4 logs the same byte counts.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        # Set up initial state
        stats.bytes_upstream = 100
        stats.bytes_downstream = 200

        with patch("asyncio.get_event_loop") as mock_loop:
            mock_loop.return_value.time.return_value = 1.0

            # Act
            # First call - should log normally
            result1 = stats.log_transfer_update()

            # Second call - below thresholds, should NOT log normally
            mock_loop.return_value.time.return_value = 1.1  # Only 0.1 seconds later
            stats.bytes_upstream = 150  # Small increase
            stats.bytes_downstream = 250  # Small increase
            result2 = stats.log_transfer_update()

            # Third call - same conditions but with force_logging=True, SHOULD log
            result3 = stats.log_transfer_update(force_logging=True)

            # Fourth call - force_logging=True should work even with no new data
            result4 = stats.log_transfer_update(force_logging=True)

            # Assert
            assert result1 is not None
            assert result2 is None  # Below thresholds, no log
            assert result3 is not None
            assert "test" in result3  # request_id
            assert "127.0.0.1" in result3  # addr
            assert "example.com" in result3  # hostname
            assert "transferred 400 bytes" in result3
            assert "up: 150, down: 250" in result3
            assert result4 is not None
            # Should show same byte counts since no new data
            assert "transferred 400 bytes" in result4
            assert "up: 150, down: 250" in result4

    def test_negative_byte_counts(self):
        """Negative byte counts are passed through the accessors unchanged.

        Pre-conditions:
            - A TransferStats with bytes_upstream -100 and bytes_downstream
              -200 (should not happen in practice).
        Steps:
            1. Read the total, upstream and downstream accessors.
        Expected results:
            - Total is -300, upstream is -100, downstream is -200.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        stats.bytes_upstream = -100
        stats.bytes_downstream = -200

        # Act
        total = stats.get_total_bytes()
        upstream = stats.get_upstream_bytes()
        downstream = stats.get_downstream_bytes()

        # Assert
        assert total == -300
        assert upstream == -100
        assert downstream == -200

    def test_very_large_byte_counts(self):
        """Very large byte counts are summed and ratioed correctly.

        Pre-conditions:
            - A TransferStats with 1 GB upstream and 2 GB downstream.
        Steps:
            1. Read get_total_bytes and get_transfer_ratio.
        Expected results:
            - Total is 3 * 10**9 and the ratio is 0.5.
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "example.com")

        stats.bytes_upstream = 10**9  # 1GB
        stats.bytes_downstream = 2 * 10**9  # 2GB

        # Act
        total = stats.get_total_bytes()
        ratio = stats.get_transfer_ratio()

        # Assert
        assert total == 3 * 10**9
        assert ratio == 0.5


class TestTransferStatsIntegration:
    """Integration tests for realistic usage patterns."""

    def test_simulated_http_request(self):
        """Simulate a typical HTTP request/response cycle.

        Pre-conditions:
            - A TransferStats for a request to api.example.com.
        Steps:
            1. Set a small upstream count (512) and larger downstream (4096).
            2. Read the total and transfer ratio.
        Expected results:
            - Total is 4608 and the ratio is 0.125.
        """
        # Arrange
        stats = TransferStats("req123", ("192.168.1.100", 54321), "api.example.com")

        # Simulate HTTP request (small upstream)
        stats.bytes_upstream = 512  # Small request

        # Simulate HTTP response (larger downstream)
        stats.bytes_downstream = 4096  # Larger response

        # Act
        total = stats.get_total_bytes()
        ratio = stats.get_transfer_ratio()

        # Assert
        assert total == 4608
        assert ratio == 512 / 4096 == 0.125

    def test_simulated_file_download(self):
        """Simulate a file download scenario.

        Pre-conditions:
            - A TransferStats for a request to cdn.example.com.
        Steps:
            1. Set a small upstream count (256) and a 10 MiB downstream.
            2. Read the total and transfer ratio.
        Expected results:
            - Total is 10 MiB + 256 and the ratio is below 0.0001.
        """
        # Arrange
        stats = TransferStats("dl456", ("192.168.1.100", 54321), "cdn.example.com")

        # Small request
        stats.bytes_upstream = 256

        # Large download
        stats.bytes_downstream = 10 * 1024 * 1024  # 10MB

        # Act
        total = stats.get_total_bytes()
        ratio = stats.get_transfer_ratio()

        # Assert
        assert total == 10 * 1024 * 1024 + 256
        assert ratio < 0.0001  # Very small ratio

    def test_simulated_file_upload(self):
        """Simulate a file upload scenario.

        Pre-conditions:
            - A TransferStats for a request to upload.example.com.
        Steps:
            1. Set a 5 MiB upstream count and a small downstream (128).
            2. Read the total and transfer ratio.
        Expected results:
            - Total is 5 MiB + 128 and the ratio is greater than 1000.
        """
        # Arrange
        stats = TransferStats("ul789", ("192.168.1.100", 54321), "upload.example.com")

        # Large upload
        stats.bytes_upstream = 5 * 1024 * 1024  # 5MB

        # Small response
        stats.bytes_downstream = 128

        # Act
        total = stats.get_total_bytes()
        ratio = stats.get_transfer_ratio()

        # Assert
        assert total == 5 * 1024 * 1024 + 128
        assert ratio > 1000  # Very large ratio


if __name__ == "__main__":
    # Run tests with verbose output
    pytest.main([__file__, "-v", "-s"])


class TestLogInjection:
    """Test that untrusted values cannot forge log lines."""

    def test_hostname_with_newline_is_logged_on_one_line(self):
        """A hostname containing a newline is logged on a single line.

        Pre-conditions:
            - A TransferStats whose hostname is "evil.com\\nFORGED".
            - 10 bytes uploaded; asyncio.get_event_loop is patched so loop
              time is 1.0.
        Steps:
            1. Call log_transfer_update.
        Expected results:
            - The returned message contains no newline character.
            - The message still contains "FORGED" (escaped, not dropped).
        """
        # Arrange
        stats = TransferStats("test", ("127.0.0.1", 12345), "evil.com\nFORGED")
        stats.bytes_upstream = 10

        with patch("asyncio.get_event_loop") as mock_loop:
            mock_loop.return_value.time.return_value = 1.0

            # Act
            result = stats.log_transfer_update()

        # Assert
        assert "\n" not in result
        assert "FORGED" in result
