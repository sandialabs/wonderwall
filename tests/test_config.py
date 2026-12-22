"""Tests for startup configuration validation (wonderwall/config.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import importlib
import logging

import pytest

from wonderwall.config import (
    ConfigError,
    env_int,
    parse_forward_ports,
    parse_log_file,
    parse_log_level,
    validate_config,
)
from wonderwall.logging_configuration import setup_logger

VALID = {"DNS_A_RECORD_IP": "1.2.3.4"}


def _errors_for(**overrides):
    with pytest.raises(ConfigError) as exc:
        validate_config({**VALID, **overrides})
    return exc.value.errors


class TestValidateConfig:
    def test_defaults(self):
        """A minimal valid environment yields the documented defaults.

        Pre-conditions:
            - Only DNS_A_RECORD_IP is set.
        Steps:
            1. Call validate_config.
        Expected results:
            - Defaults 53/80/443/30 and no forwards are returned.
        """
        # Arrange / Act
        config = validate_config(VALID)

        # Assert
        assert (config.dns_port, config.http_port, config.upstream_port) == (
            53,
            80,
            443,
        )
        assert config.auto_proxy_recheck_seconds == 30
        assert config.forward_ports == []

    @pytest.mark.parametrize("value", ["banana", "::1", "1.2.3", "256.1.1.1"])
    def test_rejects_non_ipv4_dns_ip(self, value):
        """DNS_A_RECORD_IP must be an IPv4 address.

        Pre-conditions:
            - DNS_A_RECORD_IP is set to a non-IPv4 value.
        Steps:
            1. Call validate_config.
        Expected results:
            - A ConfigError names DNS_A_RECORD_IP.
        """
        # Arrange / Act
        errors = _errors_for(DNS_A_RECORD_IP=value)

        # Assert
        assert any("DNS_A_RECORD_IP" in e and "IPv4" in e for e in errors)

    def test_requires_dns_ip(self):
        """A missing DNS_A_RECORD_IP is an error.

        Pre-conditions:
            - The environment is empty.
        Steps:
            1. Call validate_config.
        Expected results:
            - A ConfigError says DNS_A_RECORD_IP is required.
        """
        # Arrange / Act
        with pytest.raises(ConfigError, match="DNS_A_RECORD_IP is required"):
            validate_config({})

    @pytest.mark.parametrize("name", ["DNS_PORT", "HTTP_PORT", "UPSTREAM_PORT"])
    @pytest.mark.parametrize("value", ["abc", "0", "65536", "-1"])
    def test_rejects_bad_ports(self, name, value):
        """Port settings must be integers in 1-65535.

        Pre-conditions:
            - The port variable is non-numeric or out of range.
        Steps:
            1. Call validate_config.
        Expected results:
            - A ConfigError names the variable.
        """
        # Arrange / Act
        errors = _errors_for(**{name: value})

        # Assert
        assert any(e.startswith(name) for e in errors)

    @pytest.mark.parametrize("value", ["abc", "-5"])
    def test_rejects_bad_recheck_seconds(self, value):
        """AUTO_PROXY_RECHECK_SECONDS must be a non-negative integer.

        Pre-conditions:
            - The value is non-numeric or negative.
        Steps:
            1. Call validate_config.
        Expected results:
            - A ConfigError names AUTO_PROXY_RECHECK_SECONDS.
        """
        # Arrange / Act
        errors = _errors_for(AUTO_PROXY_RECHECK_SECONDS=value)

        # Assert
        assert any("AUTO_PROXY_RECHECK_SECONDS" in e for e in errors)

    def test_rejects_unknown_log_level_but_accepts_lowercase(self):
        """LOG_LEVEL is case-insensitive but must be a known level.

        Pre-conditions:
            - LOG_LEVEL is "debug", then "loud".
        Steps:
            1. Call validate_config with each.
        Expected results:
            - "debug" is accepted; "loud" raises a ConfigError naming LOG_LEVEL.
        """
        # Arrange / Act
        validate_config({**VALID, "LOG_LEVEL": "debug"})
        errors = _errors_for(LOG_LEVEL="loud")

        # Assert
        assert any("LOG_LEVEL" in e for e in errors)

    def test_reports_all_errors_in_one_message(self):
        """Every problem is listed in a single ConfigError.

        Pre-conditions:
            - Several settings are invalid at once.
        Steps:
            1. Call validate_config.
        Expected results:
            - One error per bad setting, all present in str(error).
        """
        # Arrange / Act
        with pytest.raises(ConfigError) as exc:
            validate_config(
                {"DNS_A_RECORD_IP": "banana", "DNS_PORT": "0", "FORWARD_PORTS": "h:1"}
            )

        # Assert
        message = str(exc.value)
        assert len(exc.value.errors) == 3
        for name in ("DNS_A_RECORD_IP", "DNS_PORT", "FORWARD_PORTS"):
            assert name in message

    def test_forward_port_collides_with_reserved_port(self):
        """A FORWARD_PORTS listen port may not reuse a reserved service port.

        Pre-conditions:
            - FORWARD_PORTS listens on 443 and 443 is reserved.
        Steps:
            1. Call validate_config with reserved_ports.
        Expected results:
            - A ConfigError mentions the collision.
        """
        # Arrange / Act
        with pytest.raises(ConfigError, match="collides with the SNI proxy port"):
            validate_config(
                {**VALID, "FORWARD_PORTS": "h:443:443"},
                reserved_ports={"SNI proxy": 443},
            )


class TestParseForwardPorts:
    def test_valid_entries(self):
        """Well-formed entries parse in order, ignoring blanks and whitespace.

        Pre-conditions:
            - Two valid entries with padding and an empty segment.
        Steps:
            1. Call parse_forward_ports.
        Expected results:
            - Two tuples and no errors.
        """
        # Arrange
        errors: list[str] = []

        # Act
        result = parse_forward_ports(" a:1:2 ,, b:3:4", errors)

        # Assert
        assert result == [("a", 1, 2), ("b", 3, 4)]
        assert errors == []

    @pytest.mark.parametrize(
        "raw",
        [
            "host.docker.internal:5432",
            "a:1:2:3",
            ":1:2",
            "a:x:2",
            "a:1:y",
            "a:0:2",
            "a:1:65536",
            "a:1:2,b:1:3",
        ],
    )
    def test_malformed_or_duplicate_entries_are_errors(self, raw):
        """Each malformed entry or duplicate listen port is reported.

        Pre-conditions:
            - The raw value contains a bad entry.
        Steps:
            1. Call parse_forward_ports.
        Expected results:
            - Exactly one error mentioning FORWARD_PORTS.
        """
        # Arrange
        errors: list[str] = []

        # Act
        parse_forward_ports(raw, errors)

        # Assert
        assert len(errors) == 1
        assert "FORWARD_PORTS" in errors[0]


class TestHelpers:
    def test_parse_log_level_and_file(self):
        """Level parsing is case-insensitive and empty LOG_FILE means none.

        Pre-conditions:
            - None.
        Steps:
            1. Call the helpers with representative values.
        Expected results:
            - "debug" -> DEBUG, unset -> INFO, bogus -> None; "" -> None file.
        """
        # Arrange / Act / Assert
        assert parse_log_level("debug") == logging.DEBUG
        assert parse_log_level(None) == logging.INFO
        assert parse_log_level("bogus") is None
        assert parse_log_file("") is None
        assert parse_log_file("/tmp/x.log") == "/tmp/x.log"

    def test_env_int_never_raises(self, monkeypatch):
        """Import-time reads fall back to the default for bad values.

        Pre-conditions:
            - The variable is non-numeric, then out of range, then valid.
        Steps:
            1. Call env_int for each.
        Expected results:
            - Default, default, parsed value.
        """
        # Arrange / Act / Assert
        monkeypatch.setenv("X_TEST", "abc")
        assert env_int("X_TEST", 7, 1, 10) == 7
        monkeypatch.setenv("X_TEST", "99")
        assert env_int("X_TEST", 7, 1, 10) == 7
        monkeypatch.setenv("X_TEST", "5")
        assert env_int("X_TEST", 7, 1, 10) == 5

    def test_modules_import_with_invalid_values(self, monkeypatch):
        """Bad numeric env values no longer break module import.

        Pre-conditions:
            - DNS_PORT and AUTO_PROXY_RECHECK_SECONDS are invalid.
        Steps:
            1. Reload the modules reading them.
        Expected results:
            - No exception; defaults are used.
        """
        # Arrange
        import wonderwall.dns as dns
        import wonderwall.proxy_config as proxy_config

        monkeypatch.setenv("DNS_PORT", "abc")
        monkeypatch.setenv("AUTO_PROXY_RECHECK_SECONDS", "-3")

        # Act
        try:
            importlib.reload(dns)
            importlib.reload(proxy_config)

            # Assert
            assert dns.DNS_PORT == 53
            assert proxy_config.AUTO_PROXY_RECHECK_SECONDS == 30
        finally:
            monkeypatch.undo()
            importlib.reload(dns)
            importlib.reload(proxy_config)


class TestSetupLogger:
    def test_lowercase_level_and_empty_log_file(self, monkeypatch):
        """setup_logger accepts a lowercase LOG_LEVEL and an empty LOG_FILE.

        Pre-conditions:
            - LOG_LEVEL=debug and LOG_FILE is set but empty.
        Steps:
            1. Call setup_logger.
        Expected results:
            - No error is raised and the root level is DEBUG.
        """
        # Arrange
        monkeypatch.setenv("LOG_LEVEL", "debug")
        monkeypatch.setenv("LOG_FILE", "")
        root = logging.getLogger()
        saved_handlers, saved_level = list(root.handlers), root.level

        # Act
        try:
            setup_logger()

            # Assert
            assert root.level == logging.DEBUG
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)

    def test_invalid_level_falls_back_to_info(self, monkeypatch):
        """An invalid LOG_LEVEL does not stop logging from starting.

        Pre-conditions:
            - LOG_LEVEL is not a level name.
        Steps:
            1. Call setup_logger.
        Expected results:
            - Root level is INFO.
        """
        # Arrange
        monkeypatch.setenv("LOG_LEVEL", "loud")
        root = logging.getLogger()
        saved_handlers, saved_level = list(root.handlers), root.level

        # Act
        try:
            setup_logger()

            # Assert
            assert root.level == logging.INFO
        finally:
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
