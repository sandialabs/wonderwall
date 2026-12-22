"""Tests for wonderwall DNS server resolution logic.

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import ipaddress
import socket
from unittest.mock import Mock, patch

from tests.helpers import make_config
from wonderwall.dns import (
    _catch_all_other,
    _make_catch_all_a,
    _resolve_a,
    run_dns_server,
)
from wonderwall.support.host_patterns import TrustedNames, parse_allowed_hosts

INTERNAL_NET = ipaddress.ip_network("172.128.0.0/24")
FALLBACK = "1.2.3.4"


def _gai(ip):
    """Minimal socket.getaddrinfo return value for a single IPv4 address."""
    return [(socket.AF_INET, None, None, None, (ip, 0))]


class TestResolveA:
    def test_returns_internal_ip_when_in_subnet(self):
        """Resolved address inside the internal subnet is returned as-is.

        Pre-conditions:
            - INTERNAL_NET is 172.128.0.0/24.
            - The system resolver returns 172.128.0.5 for the hostname.
        Steps:
            1. Call _resolve_a with the hostname, INTERNAL_NET and FALLBACK.
        Expected results:
            - The resolved internal address "172.128.0.5" is returned, not
              the fallback.
        """
        # Arrange
        with patch("socket.getaddrinfo", return_value=_gai("172.128.0.5")):
            # Act
            result = _resolve_a("svc.internal", INTERNAL_NET, FALLBACK)

        # Assert
        assert result == "172.128.0.5"

    def test_returns_fallback_when_external(self):
        """Resolved address outside the internal subnet yields the fallback.

        Pre-conditions:
            - INTERNAL_NET is 172.128.0.0/24.
            - The system resolver returns the public address 8.8.8.8.
        Steps:
            1. Call _resolve_a with the hostname, INTERNAL_NET and FALLBACK.
        Expected results:
            - FALLBACK is returned; the external address is not leaked.
        """
        # Arrange
        with patch("socket.getaddrinfo", return_value=_gai("8.8.8.8")):
            # Act
            result = _resolve_a("example.com", INTERNAL_NET, FALLBACK)

        # Assert
        assert result == FALLBACK

    def test_returns_fallback_when_no_subnet_configured(self):
        """Without an internal subnet, every lookup yields the fallback.

        Pre-conditions:
            - No internal subnet is configured (None).
            - The system resolver returns 172.128.0.5, which would be
              internal if a subnet were configured.
        Steps:
            1. Call _resolve_a with internal_net=None.
        Expected results:
            - FALLBACK is returned.
        """
        # Arrange
        with patch("socket.getaddrinfo", return_value=_gai("172.128.0.5")):
            # Act
            result = _resolve_a("svc.internal", None, FALLBACK)

        # Assert
        assert result == FALLBACK

    def test_returns_fallback_on_dns_error(self):
        """A resolver failure is swallowed and the fallback is returned.

        Pre-conditions:
            - INTERNAL_NET is 172.128.0.0/24.
            - socket.getaddrinfo raises socket.gaierror.
        Steps:
            1. Call _resolve_a for a hostname that cannot be resolved.
        Expected results:
            - No exception propagates.
            - FALLBACK is returned.
        """
        # Arrange
        with patch("socket.getaddrinfo", side_effect=socket.gaierror):
            # Act
            result = _resolve_a("bad.host", INTERNAL_NET, FALLBACK)

        # Assert
        assert result == FALLBACK

    def test_returns_first_matching_internal_from_multiple_results(self):
        """With several results, the internal one is selected.

        Pre-conditions:
            - INTERNAL_NET is 172.128.0.0/24.
            - The resolver returns two addresses: external 8.8.8.8 first,
              then internal 172.128.0.10.
        Steps:
            1. Call _resolve_a for the multi-address hostname.
        Expected results:
            - "172.128.0.10" is returned: the external address is skipped
              and the first in-subnet address wins.
        """
        # Arrange
        results = _gai("8.8.8.8") + _gai("172.128.0.10")
        with patch("socket.getaddrinfo", return_value=results):
            # Act
            result = _resolve_a("multi.host", INTERNAL_NET, FALLBACK)

        # Assert
        assert result == "172.128.0.10"


ALLOWED = parse_allowed_hosts("example.com")
TRUSTED = TrustedNames.parse(None)


class TestResolveATrust:
    def test_untrusted_name_is_not_looked_up(self):
        """A name outside the allowlist and trusted set never reaches the resolver.

        Pre-conditions:
            - ALLOWED_HOSTS is example.com, INTERNAL_NET is set, default trusted set.
        Steps:
            1. Call _resolve_a for an exfiltration-style name.
        Expected results:
            - None is returned and socket.getaddrinfo is never called.
        """
        # Arrange
        with patch("socket.getaddrinfo") as gai:
            # Act
            result = _resolve_a(
                "secret-DATA.exfil.attacker.net",
                INTERNAL_NET,
                FALLBACK,
                ALLOWED,
                TRUSTED,
            )

        # Assert
        assert result is None
        gai.assert_not_called()

    def test_allowed_name_is_looked_up(self):
        """Allowed names are resolved; external results yield the fallback.

        Pre-conditions:
            - ALLOWED_HOSTS is example.com; resolver returns 8.8.8.8.
        Steps:
            1. Call _resolve_a for example.com.
        Expected results:
            - FALLBACK is returned and the resolver was called.
        """
        # Arrange
        with patch("socket.getaddrinfo", return_value=_gai("8.8.8.8")) as gai:
            # Act
            result = _resolve_a("example.com", INTERNAL_NET, FALLBACK, ALLOWED, TRUSTED)

        # Assert
        assert result == FALLBACK
        gai.assert_called_once()

    def test_single_label_and_internal_names_are_trusted(self):
        """Single-label and *.internal names resolve to internal IPs without being allowed.

        Pre-conditions:
            - ALLOWED_HOSTS is example.com; resolver returns an internal IP.
        Steps:
            1. Call _resolve_a for "postgres" and "db.internal".
        Expected results:
            - The internal IP is returned for both.
        """
        for name in ("postgres", "db.internal", "DB.Internal."):
            # Arrange
            with patch("socket.getaddrinfo", return_value=_gai("172.128.0.7")):
                # Act
                result = _resolve_a(name, INTERNAL_NET, FALLBACK, ALLOWED, TRUSTED)

            # Assert
            assert result == "172.128.0.7"

    def test_trusted_but_not_allowed_external_gets_no_answer(self):
        """A trusted name resolving outside the subnet is not answered with the fallback.

        Pre-conditions:
            - "postgres" is trusted but not allowed; resolver returns 8.8.8.8
              (or fails).
        Steps:
            1. Call _resolve_a for "postgres".
        Expected results:
            - None is returned in both cases.
        """
        # Arrange / Act / Assert
        with patch("socket.getaddrinfo", return_value=_gai("8.8.8.8")):
            assert (
                _resolve_a("postgres", INTERNAL_NET, FALLBACK, ALLOWED, TRUSTED) is None
            )
        with patch("socket.getaddrinfo", side_effect=socket.gaierror):
            assert (
                _resolve_a("postgres", INTERNAL_NET, FALLBACK, ALLOWED, TRUSTED) is None
            )

    def test_allowlist_matching_ignores_case_and_trailing_dot(self):
        """Normalized names match the allowlist.

        Pre-conditions:
            - ALLOWED_HOSTS is example.com; no internal subnet.
        Steps:
            1. Call _resolve_a for "EXAMPLE.com.".
        Expected results:
            - FALLBACK is returned.
        """
        # Act
        result = _resolve_a("EXAMPLE.com.", None, FALLBACK, ALLOWED, TRUSTED)

        # Assert
        assert result == FALLBACK


class TestTrustedNames:
    def test_custom_and_empty_configuration(self):
        """TRUSTED_DNS_DOMAINS parsing: custom patterns, and empty disables defaults.

        Pre-conditions:
            - None.
        Steps:
            1. Parse a custom value and an empty value.
        Expected results:
            - Custom patterns match; single-label is only trusted when listed;
              empty trusts nothing.
        """
        # Arrange
        custom = TrustedNames.parse("*.corp.example.com")
        empty = TrustedNames.parse("")

        # Assert
        assert custom.matches("a.corp.example.com")
        assert not custom.matches("postgres")
        assert not custom.matches("a.internal")
        assert not empty.matches("postgres")
        assert not empty.matches("a.internal")


class TestCatchAllA:
    def test_returns_a_record_with_fallback_ip(self):
        """Handler without a subnet answers with the fallback IP.

        Pre-conditions:
            - The handler is built with internal_net=None and FALLBACK.
            - A mock query is named "example.com".
        Steps:
            1. Build the handler with _make_catch_all_a.
            2. Invoke the handler with the query.
        Expected results:
            - The returned record carries FALLBACK as its data.
        """
        # Arrange
        handler = _make_catch_all_a(None, FALLBACK)
        query = Mock()
        query.name = "example.com"

        # Act
        result = handler(query)

        # Assert
        assert result._record_kwargs["data"] == FALLBACK

    def test_returns_a_record_with_internal_ip(self):
        """Handler with a subnet answers with the resolved internal IP.

        Pre-conditions:
            - The handler is built with internal subnet 10.0.0.0/8.
            - The system resolver returns 10.0.0.5 for the queried name.
        Steps:
            1. Build the handler with _make_catch_all_a.
            2. Invoke the handler with a query named "svc.internal".
        Expected results:
            - The returned record carries "10.0.0.5" as its data, not
              the fallback.
        """
        # Arrange
        net = ipaddress.ip_network("10.0.0.0/8")
        handler = _make_catch_all_a(net, FALLBACK)
        query = Mock()
        query.name = "svc.internal"

        # Act
        with patch("socket.getaddrinfo", return_value=_gai("10.0.0.5")):
            result = handler(query)

        # Assert
        assert result._record_kwargs["data"] == "10.0.0.5"


class TestCatchAllOther:
    def test_returns_none(self):
        """Non-A queries are ignored.

        Pre-conditions:
            - A generic mock query object is available.
        Steps:
            1. Call _catch_all_other with the query.
        Expected results:
            - None is returned (no record is produced).
        """
        # Arrange
        query = Mock()

        # Act
        result = _catch_all_other(query)

        # Assert
        assert result is None


class TestRunDnsServer:
    def test_starts_without_internal_subnet(self):
        """Server starts when only the A record IP is configured.

        Pre-conditions:
            - Config has dns_a_record_ip 1.2.3.4 and no internal_subnet.
            - DirectApplication is mocked so no real server starts.
        Steps:
            1. Call run_dns_server(config).
        Expected results:
            - The application's run() is called exactly once.
        """
        # Arrange
        config = make_config(internal_subnet=None)
        with patch("wonderwall.dns.DirectApplication") as mock_app:
            mock_app.return_value.run.return_value = None

            # Act
            run_dns_server(config)

            # Assert
            mock_app.return_value.run.assert_called_once()

    def test_starts_with_internal_subnet(self):
        """Server starts when an internal subnet is also configured.

        Pre-conditions:
            - Config has dns_a_record_ip 1.2.3.4 and internal_subnet 10.0.0.0/8.
            - DirectApplication is mocked so no real server starts.
        Steps:
            1. Call run_dns_server(config).
        Expected results:
            - The application's run() is called exactly once.
        """
        # Arrange
        config = make_config(internal_subnet=ipaddress.ip_network("10.0.0.0/8"))
        with patch("wonderwall.dns.DirectApplication") as mock_app:
            mock_app.return_value.run.return_value = None

            # Act
            run_dns_server(config)

            # Assert
            mock_app.return_value.run.assert_called_once()

    def test_binds_configured_port(self):
        """The UDP transport listens on the configured dns_port.

        Pre-conditions:
            - Config has dns_port 5353.
            - DirectApplication and UDPv4Transport are mocked.
        Steps:
            1. Call run_dns_server(config).
        Expected results:
            - UDPv4Transport was built with ("0.0.0.0", 5353).
        """
        # Arrange
        config = make_config(dns_port=5353)

        # Act
        with (
            patch("wonderwall.dns.DirectApplication"),
            patch("wonderwall.dns.UDPv4Transport") as mock_transport,
        ):
            run_dns_server(config)

        # Assert
        mock_transport.assert_called_once_with("0.0.0.0", 5353)
