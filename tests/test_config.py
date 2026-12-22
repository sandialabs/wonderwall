"""Tests for startup configuration validation (wonderwall/config.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import logging
import socket
import tempfile

import pytest

from wonderwall.config import (
    ConfigError,
    check_bind_preconditions,
    parse_dns_a_record_ip,
    parse_forward_ports,
    parse_http_upstream_ports,
    parse_internal_subnet,
    parse_log_file,
    parse_log_level,
    prepare_static_dir,
    validate_config,
)
from wonderwall.logging_configuration import setup_logger

VALID = {"DNS_A_RECORD_IP": "1.2.3.4", "STATIC_DIR": tempfile.mkdtemp()}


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

    @pytest.mark.parametrize(
        "name", ["DNS_PORT", "HTTP_PORT", "HTTPS_PORT", "UPSTREAM_PORT"]
    )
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

    def test_forward_port_collides_with_https_port(self):
        """A FORWARD_PORTS listen port may not reuse the HTTPS_PORT.

        Pre-conditions:
            - FORWARD_PORTS listens on 443 and HTTPS_PORT is the default 443.
        Steps:
            1. Call validate_config.
        Expected results:
            - A ConfigError mentions the collision.
        """
        # Arrange / Act
        with pytest.raises(ConfigError, match="collides with the SNI proxy port"):
            validate_config({**VALID, "FORWARD_PORTS": "h:443:443"})


class TestClientHelloTimeout:
    def test_default_and_override(self):
        """CLIENT_HELLO_TIMEOUT defaults to 10 seconds and can be overridden.

        Pre-conditions:
            - CLIENT_HELLO_TIMEOUT unset, then "2.5".
        Steps:
            1. Call validate_config for each.
        Expected results:
            - client_hello_timeout is 10.0, then 2.5.
        """
        # Arrange / Act
        default = validate_config(VALID).client_hello_timeout
        custom = validate_config({**VALID, "CLIENT_HELLO_TIMEOUT": "2.5"})

        # Assert
        assert default == 10.0
        assert custom.client_hello_timeout == 2.5

    @pytest.mark.parametrize("value", ["abc", "0", "-1", "nan", "inf"])
    def test_rejects_invalid_values(self, value):
        """A non-numeric, non-positive or non-finite timeout is reported at startup.

        Pre-conditions:
            - CLIENT_HELLO_TIMEOUT is an invalid value.
        Steps:
            1. Call validate_config.
        Expected results:
            - ConfigError mentions CLIENT_HELLO_TIMEOUT (this used to crash at import).
        """
        # Arrange / Act
        errors = _errors_for(CLIENT_HELLO_TIMEOUT=value)

        # Assert
        assert any("CLIENT_HELLO_TIMEOUT" in e for e in errors)


class TestServicePortCollisions:
    def test_forward_port_collides_with_configured_dns_and_http_ports(self):
        """FORWARD_PORTS may not reuse the (possibly customised) DNS or HTTP port.

        Pre-conditions:
            - DNS_PORT=5353 and HTTP_PORT=8080; FORWARD_PORTS listens on both.
        Steps:
            1. Call validate_config.
        Expected results:
            - ConfigError mentions both collisions, with no caller-supplied reserved_ports.
        """
        # Arrange / Act
        errors = _errors_for(
            DNS_PORT="5353", HTTP_PORT="8080", FORWARD_PORTS="h:5353:1,h:8080:1"
        )

        # Assert
        assert any("DNS server port (5353)" in e for e in errors)
        assert any("HTTP proxy port (8080)" in e for e in errors)


class TestEagerServiceConfig:
    def test_rejects_invalid_internal_subnet(self):
        """A typo in INTERNAL_SUBNET is reported at startup, not inside the DNS thread.

        Pre-conditions:
            - INTERNAL_SUBNET is "172.128.0.0/240".
            - LOG_LEVEL is also invalid.
        Steps:
            1. Call validate_config.
        Expected results:
            - ConfigError lists both INTERNAL_SUBNET and LOG_LEVEL.
        """
        # Arrange / Act
        errors = _errors_for(INTERNAL_SUBNET="172.128.0.0/240", LOG_LEVEL="loud")

        # Assert
        assert any("INTERNAL_SUBNET" in e for e in errors)
        assert any("LOG_LEVEL" in e for e in errors)

    def test_accepts_valid_internal_subnet(self):
        """A valid CIDR passes validation.

        Pre-conditions:
            - INTERNAL_SUBNET is "172.128.0.0/24".
        Steps:
            1. Call validate_config.
        Expected results:
            - No ConfigError is raised.
        """
        # Arrange / Act / Assert
        validate_config({**VALID, "INTERNAL_SUBNET": "172.128.0.0/24"})

    def test_rejects_uncreatable_static_dir(self, tmp_path):
        """A STATIC_DIR that cannot be created is reported at startup.

        Pre-conditions:
            - STATIC_DIR is beneath a regular file, so it cannot be created.
        Steps:
            1. Call validate_config.
        Expected results:
            - ConfigError mentions STATIC_DIR.
        """
        # Arrange
        blocker = tmp_path / "file"
        blocker.write_text("x")

        # Act
        errors = _errors_for(
            STATIC_DIR=str(blocker / "static"), STATIC_DOMAIN="cooldomain.com"
        )

        # Assert
        assert any("STATIC_DIR" in e for e in errors)


class TestSharedServiceParsers:
    def test_internal_subnet_is_trimmed_and_blank_is_unset(self):
        """INTERNAL_SUBNET is cleaned the same way for every caller.

        Pre-conditions:
            - Values with surrounding whitespace, blank, and None.
        Steps:
            1. Call parse_internal_subnet on each.
        Expected results:
            - Padded CIDR parses; blank and None give None.
        """
        # Arrange / Act / Assert
        assert str(parse_internal_subnet("  10.0.0.0/8 ")) == "10.0.0.0/8"
        assert parse_internal_subnet("   ") is None
        assert parse_internal_subnet(None) is None

    def test_padded_subnet_valid_for_startup_and_dns_thread(self):
        """A padded INTERNAL_SUBNET is accepted by validate_config and gives the same network.

        Pre-conditions:
            - INTERNAL_SUBNET has leading and trailing spaces.
        Steps:
            1. Call validate_config.
            2. Call parse_internal_subnet on the same raw value.
        Expected results:
            - Both agree on the network.
        """
        # Arrange
        raw = " 172.128.0.0/24 "

        # Act
        config = validate_config({**VALID, "INTERNAL_SUBNET": raw})

        # Assert
        assert config.internal_subnet == parse_internal_subnet(raw)

    def test_internal_subnet_invalid_raises(self):
        """An invalid CIDR raises ValueError naming the variable.

        Pre-conditions:
            - Value "172.128.0.0/240".
        Steps:
            1. Call parse_internal_subnet.
        Expected results:
            - ValueError mentioning INTERNAL_SUBNET.
        """
        # Arrange / Act / Assert
        with pytest.raises(ValueError, match="INTERNAL_SUBNET"):
            parse_internal_subnet("172.128.0.0/240")

    def test_dns_a_record_ip_trimmed_and_validated(self):
        """DNS_A_RECORD_IP is stripped, and missing or non-IPv4 values raise.

        Pre-conditions:
            - Padded valid, missing, and IPv6 values.
        Steps:
            1. Call parse_dns_a_record_ip on each.
        Expected results:
            - Padded value is returned trimmed; others raise ValueError.
        """
        # Arrange / Act / Assert
        assert parse_dns_a_record_ip(" 1.2.3.4 ") == "1.2.3.4"
        with pytest.raises(ValueError, match="required"):
            parse_dns_a_record_ip(None)
        with pytest.raises(ValueError, match="IPv4"):
            parse_dns_a_record_ip("::1")

    def test_prepare_static_dir_trims_and_creates(self, tmp_path):
        """STATIC_DIR is stripped and created, with blank meaning the default.

        Pre-conditions:
            - A padded path to a not-yet-existing directory.
        Steps:
            1. Call prepare_static_dir.
        Expected results:
            - The trimmed path is returned and exists.
        """
        # Arrange
        target = tmp_path / "new"

        # Act
        result = prepare_static_dir(f"  {target} ")

        # Assert
        assert result == str(target)
        assert target.is_dir()


class TestCheckBindPreconditions:
    def test_reports_ports_already_in_use(self):
        """Ports that are already bound are reported together.

        Pre-conditions:
            - A UDP socket and a TCP socket (listening) hold ephemeral ports.
        Steps:
            1. Build a Config using those ports for DNS and HTTP.
            2. Call check_bind_preconditions.
        Expected results:
            - ConfigError mentions DNS_PORT and HTTP_PORT.
        """
        # Arrange
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp,
        ):
            udp.bind(("0.0.0.0", 0))
            tcp.bind(("0.0.0.0", 0))
            tcp.listen()
            config = validate_config(
                {
                    **VALID,
                    "DNS_PORT": str(udp.getsockname()[1]),
                    "HTTP_PORT": str(tcp.getsockname()[1]),
                }
            )

            # Act
            with pytest.raises(ConfigError) as exc:
                check_bind_preconditions(config)

        # Assert
        assert any("DNS_PORT" in e for e in exc.value.errors)
        assert any("HTTP_PORT" in e for e in exc.value.errors)

    def test_passes_when_ports_free(self):
        """Free ports pass the precheck.

        Pre-conditions:
            - Ephemeral ports are released before the check.
        Steps:
            1. Call check_bind_preconditions.
        Expected results:
            - No exception.
        """
        # Arrange
        with socket.socket() as s:
            s.bind(("0.0.0.0", 0))
            port = s.getsockname()[1]
        config = validate_config(
            {**VALID, "DNS_PORT": str(port), "HTTP_PORT": str(port)}
        )

        # Act / Assert
        check_bind_preconditions(config)


class TestParseHttpUpstreamPorts:
    @pytest.mark.parametrize("raw", [None, "", "  "])
    def test_default_is_port_80(self, raw):
        """Unset or blank HTTP_UPSTREAM_PORT permits only port 80.

        Pre-conditions:
            - The value is None, empty or whitespace-only.
        Steps:
            1. Call parse_http_upstream_ports.
        Expected results:
            - The result is {80} and no errors are reported.
        """
        # Arrange
        errors: list[str] = []

        # Act
        ports = parse_http_upstream_ports(raw, errors)

        # Assert
        assert ports == frozenset({80})
        assert errors == []

    @pytest.mark.parametrize(
        "raw, expected",
        [
            ("8080", {8080}),
            ("80,8080", {80, 8080}),
            (" 80 , 443 ,80", {80, 443}),
        ],
    )
    def test_parses_comma_separated_ports(self, raw, expected):
        """Single ports are accepted, tolerating whitespace and duplicates.

        Pre-conditions:
            - The value is one or more valid ports separated by commas.
        Steps:
            1. Call parse_http_upstream_ports.
        Expected results:
            - The result holds exactly the listed ports and no errors are reported.
        """
        # Arrange
        errors: list[str] = []

        # Act
        ports = parse_http_upstream_ports(raw, errors)

        # Assert
        assert ports == frozenset(expected)
        assert errors == []

    @pytest.mark.parametrize(
        "raw", ["80-90", "abc", "0", "65536", "-1", "80,,443", "80,x", "8 0"]
    )
    def test_rejects_invalid_entries(self, raw):
        """Ranges, non-numeric, out-of-range and empty entries are reported.

        Pre-conditions:
            - The value contains an entry that is not a single port in 1-65535.
        Steps:
            1. Call parse_http_upstream_ports.
        Expected results:
            - Each error names HTTP_UPSTREAM_PORT.
            - The result falls back to the default {80}.
        """
        # Arrange
        errors: list[str] = []

        # Act
        ports = parse_http_upstream_ports(raw, errors)

        # Assert
        assert errors and all(e.startswith("HTTP_UPSTREAM_PORT") for e in errors)
        assert ports == frozenset({80})

    def test_validate_config_reports_bad_value(self):
        """validate_config surfaces an invalid HTTP_UPSTREAM_PORT.

        Pre-conditions:
            - HTTP_UPSTREAM_PORT is a range ("80-90").
        Steps:
            1. Call validate_config.
        Expected results:
            - A reported error names HTTP_UPSTREAM_PORT.
        """
        # Arrange / Act
        errors = _errors_for(HTTP_UPSTREAM_PORT="80-90")

        # Assert
        assert any(e.startswith("HTTP_UPSTREAM_PORT") for e in errors)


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
