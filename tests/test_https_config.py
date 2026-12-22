"""Tests for wonderwall TLS proxy configuration (ALLOWED_HOSTS / STATIC_DOMAIN).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import wonderwall.https_proxy as proxy_module
from tests.helpers import build_client_hello
from wonderwall.https_proxy import (
    _parse_allowed_hosts,
    handle_tls,
)

# ─────────────────────────────────────────────
# _parse_allowed_hosts
# ─────────────────────────────────────────────


class TestParseAllowedHosts:
    def test_returns_none_when_env_not_set(self):
        """_parse_allowed_hosts(None) means no restriction.

        Pre-conditions:
            - The env value is None.
        Steps:
            1. Call _parse_allowed_hosts(None).
        Expected results:
            - The result is None.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_allowed_hosts(None)

        # Assert
        assert result is None

    def test_returns_none_for_empty_string(self):
        """_parse_allowed_hosts("") means no restriction.

        Pre-conditions:
            - The env value is an empty string.
        Steps:
            1. Call _parse_allowed_hosts("").
        Expected results:
            - The result is None.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_allowed_hosts("")

        # Assert
        assert result is None

    def test_single_pattern(self):
        """A single host yields a list with one compiled pattern.

        Pre-conditions:
            - The env value is "example.com".
        Steps:
            1. Call _parse_allowed_hosts("example.com").
        Expected results:
            - The result is a list of length 1.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_allowed_hosts("example.com")

        # Assert
        assert result is not None
        assert len(result) == 1

    def test_multiple_patterns(self):
        """A comma-separated value yields one pattern per entry.

        Pre-conditions:
            - The env value is "foo.com,bar.com".
        Steps:
            1. Call _parse_allowed_hosts on the value.
        Expected results:
            - The result is a list of length 2.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_allowed_hosts("foo.com,bar.com")

        # Assert
        assert result is not None
        assert len(result) == 2

    def test_strips_whitespace(self):
        """Whitespace around entries is ignored.

        Pre-conditions:
            - The env value is " foo.com , bar.com ".
        Steps:
            1. Call _parse_allowed_hosts on the value.
        Expected results:
            - The result is a list of length 2.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_allowed_hosts(" foo.com , bar.com ")

        # Assert
        assert result is not None
        assert len(result) == 2

    def test_exact_pattern_matches_hostname(self):
        """An exact pattern matches the identical hostname.

        Pre-conditions:
            - The env value is "example.com".
        Steps:
            1. Parse the value.
            2. fullmatch "example.com" against the first pattern.
        Expected results:
            - The match succeeds.
        """
        # Arrange
        result = _parse_allowed_hosts("example.com")

        # Act
        match = result[0].fullmatch("example.com") if result else None

        # Assert
        assert result is not None
        assert match

    def test_exact_pattern_does_not_match_subdomain(self):
        """An exact pattern does not match a subdomain.

        Pre-conditions:
            - The env value is "example.com".
        Steps:
            1. Parse the value.
            2. fullmatch "sub.example.com" against the first pattern.
        Expected results:
            - There is no match.
        """
        # Arrange
        result = _parse_allowed_hosts("example.com")

        # Act
        match = result[0].fullmatch("sub.example.com") if result else None

        # Assert
        assert result is not None
        assert not match

    def test_leading_wildcard_matches_single_level_subdomain(self):
        """A leading wildcard matches a one-level subdomain.

        Pre-conditions:
            - The env value is "*.example.com".
        Steps:
            1. Parse the value.
            2. fullmatch "something.example.com" against the first pattern.
        Expected results:
            - The match succeeds.
        """
        # Arrange
        result = _parse_allowed_hosts("*.example.com")

        # Act
        match = result[0].fullmatch("something.example.com") if result else None

        # Assert
        assert result is not None
        assert match

    def test_leading_wildcard_matches_multi_level_subdomain(self):
        """A leading wildcard matches a multi-level subdomain.

        Pre-conditions:
            - The env value is "*.example.com".
        Steps:
            1. Parse the value.
            2. fullmatch "something.anotherthing.example.com" against the
               first pattern.
        Expected results:
            - The match succeeds.
        """
        # Arrange
        result = _parse_allowed_hosts("*.example.com")

        # Act
        match = (
            result[0].fullmatch("something.anotherthing.example.com")
            if result
            else None
        )

        # Assert
        assert result is not None
        assert match

    def test_leading_wildcard_does_not_match_bare_domain(self):
        """A leading wildcard does not match the bare domain.

        Pre-conditions:
            - The env value is "*.example.com".
        Steps:
            1. Parse the value.
            2. fullmatch "example.com" against the first pattern.
        Expected results:
            - There is no match.
        """
        # Arrange
        result = _parse_allowed_hosts("*.example.com")

        # Act
        match = result[0].fullmatch("example.com") if result else None

        # Assert
        assert result is not None
        assert not match

    def test_inline_wildcard_matches_single_label(self):
        """An inline wildcard matches within a single label.

        Pre-conditions:
            - The env value is "some*.blah.com".
        Steps:
            1. Parse the value.
            2. fullmatch "something.blah.com" against the first pattern.
        Expected results:
            - The match succeeds.
        """
        # Arrange
        result = _parse_allowed_hosts("some*.blah.com")

        # Act
        match = result[0].fullmatch("something.blah.com") if result else None

        # Assert
        assert result is not None
        assert match

    def test_inline_wildcard_does_not_match_across_labels(self):
        """An inline wildcard does not span multiple labels.

        Pre-conditions:
            - The env value is "some*.blah.com".
        Steps:
            1. Parse the value.
            2. fullmatch "something.anotherthing.blah.com" against the first
               pattern.
        Expected results:
            - There is no match.
        """
        # Arrange
        result = _parse_allowed_hosts("some*.blah.com")

        # Act
        match = (
            result[0].fullmatch("something.anotherthing.blah.com") if result else None
        )

        # Assert
        assert result is not None
        assert not match

    def test_multiple_patterns_match_as_or(self):
        """Multiple patterns are combined with OR semantics.

        Pre-conditions:
            - The env value is "good.com,*.internal.net".
        Steps:
            1. Parse the value.
            2. Test "good.com", "api.internal.net" and "evil.com" against
               all patterns.
        Expected results:
            - "good.com" and "api.internal.net" each match some pattern.
            - "evil.com" matches none.
        """
        # Arrange
        result = _parse_allowed_hosts("good.com,*.internal.net")

        # Act
        matches_good = result is not None and any(
            p.fullmatch("good.com") for p in result
        )
        matches_api = result is not None and any(
            p.fullmatch("api.internal.net") for p in result
        )
        matches_evil = result is not None and any(
            p.fullmatch("evil.com") for p in result
        )

        # Assert
        assert result is not None
        assert matches_good
        assert matches_api
        assert not matches_evil

    def test_empty_list_blocks_all_hosts(self):
        """An empty ALLOWED_HOSTS list blocks every host.

        Pre-conditions:
            - A ClientHello for "anything.com".
            - ALLOWED_HOSTS is temporarily [] and STATIC_DOMAIN is "".
        Steps:
            1. Await handle_tls(reader, writer).
            2. Restore the module settings.
        Expected results:
            - writer.close is called once.
        """

        async def _test():
            # Arrange
            reader = asyncio.StreamReader()
            reader.feed_data(build_client_hello("anything.com"))
            reader.feed_eof()
            writer = MagicMock()
            writer.get_extra_info = MagicMock(return_value=("127.0.0.1", 12345))
            writer.close = MagicMock()
            writer.drain = AsyncMock()
            writer.write = MagicMock()
            original_allowed, original_static = (
                proxy_module.ALLOWED_HOSTS,
                proxy_module.STATIC_DOMAIN,
            )

            # Act
            try:
                proxy_module.ALLOWED_HOSTS = []
                proxy_module.STATIC_DOMAIN = ""
                await handle_tls(reader, writer)
            finally:
                proxy_module.ALLOWED_HOSTS = original_allowed
                proxy_module.STATIC_DOMAIN = original_static

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())


# ─────────────────────────────────────────────
# ALLOWED_HOSTS env var loading
# ─────────────────────────────────────────────


class TestAllowedHostsEnvVar:
    def test_module_loads_allowed_hosts_from_env(self, monkeypatch):
        """Reloading the module parses ALLOWED_HOSTS from the environment.

        Pre-conditions:
            - ALLOWED_HOSTS env var is "example.com,*.internal" (monkeypatch).
        Steps:
            1. Reload wonderwall.https_proxy.
        Expected results:
            - m.ALLOWED_HOSTS is a list of two patterns.
            - The first matches "example.com"; the second matches
              "api.internal".
        """
        import importlib

        # Arrange
        monkeypatch.setenv("ALLOWED_HOSTS", "example.com,*.internal")
        import wonderwall.https_proxy as m

        # Act
        importlib.reload(m)

        # Assert
        assert m.ALLOWED_HOSTS is not None
        assert len(m.ALLOWED_HOSTS) == 2
        assert m.ALLOWED_HOSTS[0].fullmatch("example.com")
        assert m.ALLOWED_HOSTS[1].fullmatch("api.internal")

    def test_module_allows_all_when_env_not_set(self, monkeypatch):
        """Reloading without ALLOWED_HOSTS leaves it as None (allow all).

        Pre-conditions:
            - ALLOWED_HOSTS env var is removed (monkeypatch).
        Steps:
            1. Reload wonderwall.https_proxy.
        Expected results:
            - m.ALLOWED_HOSTS is None.
        """
        import importlib

        # Arrange
        monkeypatch.delenv("ALLOWED_HOSTS", raising=False)
        import wonderwall.https_proxy as m

        # Act
        importlib.reload(m)

        # Assert
        assert m.ALLOWED_HOSTS is None


# ─────────────────────────────────────────────
# STATIC_DOMAIN env var loading
# ─────────────────────────────────────────────


class TestStaticDomainEnvVar:
    def test_module_loads_static_domain_from_env(self, monkeypatch):
        """Reloading the module reads STATIC_DOMAIN from the environment.

        Pre-conditions:
            - STATIC_DOMAIN env var is "mystatic.local" (monkeypatch).
        Steps:
            1. Reload wonderwall.https_proxy.
        Expected results:
            - m.STATIC_DOMAIN equals "mystatic.local".
        """
        import importlib

        # Arrange
        monkeypatch.setenv("STATIC_DOMAIN", "mystatic.local")
        import wonderwall.https_proxy as m

        # Act
        importlib.reload(m)

        # Assert
        assert m.STATIC_DOMAIN == "mystatic.local"

    def test_module_defaults_static_domain_to_hostname(self, monkeypatch):
        """Without STATIC_DOMAIN set, the module defaults to the machine hostname.

        Pre-conditions:
            - STATIC_DOMAIN env var is removed (monkeypatch).
        Steps:
            1. Reload wonderwall.https_proxy.
        Expected results:
            - m.STATIC_DOMAIN equals socket.gethostname().
        """
        import importlib
        import socket

        # Arrange
        monkeypatch.delenv("STATIC_DOMAIN", raising=False)
        import wonderwall.https_proxy as m

        # Act
        importlib.reload(m)

        # Assert
        assert m.STATIC_DOMAIN == socket.gethostname()
