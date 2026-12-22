"""Tests for wonderwall forward-proxy env var helpers (wonderwall/proxy_config.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import asyncio
import importlib
import socket
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from wonderwall import proxy_config
from wonderwall.proxy_config import (
    _connect_via_proxy,
    _env_flag,
    _get_proxy_url,
    _hostname_bypasses_proxy,
    _parse_no_proxy,
    _parse_proxy_host_port,
    _proxy_cache_valid,
    _record_proxy_unresolvable,
    open_upstream_connection,
    open_upstream_http_connection,
)

_ALL_PROXY_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
_ALL_NO_PROXY_VARS = ("NO_PROXY", "no_proxy")


@pytest.fixture(autouse=True)
def _reset_auto_proxy_cache():
    """Ensure AUTO_PROXY's DNS-unresolvable cache never leaks between tests, regardless of order."""
    proxy_config._proxy_unresolvable_until = 0.0
    yield
    proxy_config._proxy_unresolvable_until = 0.0


# ─────────────────────────────────────────────
# _get_proxy_url
# ─────────────────────────────────────────────


class TestGetProxyUrl:
    def test_returns_none_for_empty_env(self):
        """An empty environment yields no proxy URL.

        Pre-conditions:
            - The env mapping is empty.
        Steps:
            1. Call _get_proxy_url with an empty dict.
        Expected results:
            - None is returned.
        """
        # Arrange
        env = {}

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result is None

    def test_returns_https_proxy_uppercase(self):
        """HTTPS_PROXY is read when it is the only proxy variable set.

        Pre-conditions:
            - env contains only HTTPS_PROXY=http://proxy:3128.
        Steps:
            1. Call _get_proxy_url with that env.
        Expected results:
            - "http://proxy:3128" is returned.
        """
        # Arrange
        env = {"HTTPS_PROXY": "http://proxy:3128"}

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result == "http://proxy:3128"

    def test_uppercase_https_beats_lowercase_https(self):
        """HTTPS_PROXY takes precedence over https_proxy.

        Pre-conditions:
            - env contains both HTTPS_PROXY (upper) and https_proxy (lower)
              with different values.
        Steps:
            1. Call _get_proxy_url with that env.
        Expected results:
            - The uppercase variable's value is returned.
        """
        # Arrange
        env = {"HTTPS_PROXY": "http://upper:3128", "https_proxy": "http://lower:3128"}

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result == "http://upper:3128"

    def test_uppercase_https_beats_uppercase_http(self):
        """HTTPS_PROXY takes precedence over HTTP_PROXY.

        Pre-conditions:
            - env contains both HTTPS_PROXY and HTTP_PROXY with different values.
        Steps:
            1. Call _get_proxy_url with that env.
        Expected results:
            - The HTTPS_PROXY value is returned.
        """
        # Arrange
        env = {
            "HTTPS_PROXY": "http://https-proxy:3128",
            "HTTP_PROXY": "http://http-proxy:3128",
        }

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result == "http://https-proxy:3128"

    def test_falls_through_to_lowercase_http_proxy_as_last_resort(self):
        """http_proxy is used when no other proxy variable is set.

        Pre-conditions:
            - env contains only http_proxy (lowercase).
        Steps:
            1. Call _get_proxy_url with that env.
        Expected results:
            - The http_proxy value is returned.
        """
        # Arrange
        env = {"http_proxy": "http://last-resort:3128"}

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result == "http://last-resort:3128"

    def test_skips_empty_string_values(self):
        """An empty-string variable is ignored in favour of the next candidate.

        Pre-conditions:
            - env has HTTPS_PROXY="" and https_proxy="http://lower:3128".
        Steps:
            1. Call _get_proxy_url with that env.
        Expected results:
            - The lowercase https_proxy value is returned.
        """
        # Arrange
        env = {"HTTPS_PROXY": "", "https_proxy": "http://lower:3128"}

        # Act
        result = _get_proxy_url(env)

        # Assert
        assert result == "http://lower:3128"

    def test_defaults_to_os_environ(self, monkeypatch):
        """With no argument, _get_proxy_url reads os.environ.

        Pre-conditions:
            - All proxy variables are cleared from os.environ.
            - HTTPS_PROXY=http://from-environ:3128 is set via monkeypatch.
        Steps:
            1. Call _get_proxy_url() without arguments.
        Expected results:
            - "http://from-environ:3128" is returned.
        """
        # Arrange
        for var in _ALL_PROXY_VARS:
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("HTTPS_PROXY", "http://from-environ:3128")

        # Act
        result = _get_proxy_url()

        # Assert
        assert result == "http://from-environ:3128"


# ─────────────────────────────────────────────
# _env_flag
# ─────────────────────────────────────────────


class TestEnvFlag:
    def test_returns_false_for_empty_env(self):
        """A flag absent from the environment is False.

        Pre-conditions:
            - The env mapping is empty.
        Steps:
            1. Call _env_flag("AUTO_PROXY", {}).
        Expected results:
            - False is returned.
        """
        # Arrange
        env = {}

        # Act
        result = _env_flag("AUTO_PROXY", env)

        # Assert
        assert result is False

    def test_recognizes_truthy_values_case_insensitively(self):
        """1/true/yes/on are truthy in any letter case.

        Pre-conditions:
            - Candidate values: "1", "true", "True", "TRUE", "yes", "Yes",
              "on", "ON".
        Steps:
            1. Call _env_flag("AUTO_PROXY", ...) once per candidate value.
        Expected results:
            - Every call returns True.
        """
        # Arrange
        values = ("1", "true", "True", "TRUE", "yes", "Yes", "on", "ON")

        # Act
        results = [_env_flag("AUTO_PROXY", {"AUTO_PROXY": value}) for value in values]

        # Assert
        for result in results:
            assert result is True

    def test_returns_false_for_other_values(self):
        """Non-truthy strings (including empty) evaluate to False.

        Pre-conditions:
            - Candidate values: "0", "false", "no", "off", "nope", "".
        Steps:
            1. Call _env_flag("AUTO_PROXY", ...) once per candidate value.
        Expected results:
            - Every call returns False.
        """
        # Arrange
        values = ("0", "false", "no", "off", "nope", "")

        # Act
        results = [_env_flag("AUTO_PROXY", {"AUTO_PROXY": value}) for value in values]

        # Assert
        for result in results:
            assert result is False

    def test_strips_whitespace(self):
        """Surrounding whitespace is ignored when evaluating the flag.

        Pre-conditions:
            - AUTO_PROXY is "  true  ".
        Steps:
            1. Call _env_flag("AUTO_PROXY", env).
        Expected results:
            - True is returned.
        """
        # Arrange
        env = {"AUTO_PROXY": "  true  "}

        # Act
        result = _env_flag("AUTO_PROXY", env)

        # Assert
        assert result is True

    def test_defaults_to_os_environ(self, monkeypatch):
        """With no env argument, _env_flag reads os.environ.

        Pre-conditions:
            - AUTO_PROXY=true is set in os.environ via monkeypatch.
        Steps:
            1. Call _env_flag("AUTO_PROXY") without an env mapping.
        Expected results:
            - True is returned.
        """
        # Arrange
        monkeypatch.setenv("AUTO_PROXY", "true")

        # Act
        result = _env_flag("AUTO_PROXY")

        # Assert
        assert result is True


# ─────────────────────────────────────────────
# _parse_no_proxy
# ─────────────────────────────────────────────


class TestParseNoProxy:
    def test_returns_empty_list_for_none(self):
        """None input yields an empty list.

        Pre-conditions:
            - The NO_PROXY value is None.
        Steps:
            1. Call _parse_no_proxy(None).
        Expected results:
            - [] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy(None)

        # Assert
        assert result == []

    def test_returns_empty_list_for_empty_string(self):
        """An empty string yields an empty list.

        Pre-conditions:
            - The NO_PROXY value is "".
        Steps:
            1. Call _parse_no_proxy("").
        Expected results:
            - [] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("")

        # Assert
        assert result == []

    def test_single_entry(self):
        """A single hostname parses to a one-element list.

        Pre-conditions:
            - The NO_PROXY value is "example.com".
        Steps:
            1. Call _parse_no_proxy("example.com").
        Expected results:
            - ["example.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("example.com")

        # Assert
        assert result == ["example.com"]

    def test_multiple_entries(self):
        """Comma-separated entries are split into a list.

        Pre-conditions:
            - The NO_PROXY value is "foo.com,bar.com".
        Steps:
            1. Call _parse_no_proxy("foo.com,bar.com").
        Expected results:
            - ["foo.com", "bar.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("foo.com,bar.com")

        # Assert
        assert result == ["foo.com", "bar.com"]

    def test_strips_whitespace(self):
        """Whitespace around entries is removed.

        Pre-conditions:
            - The NO_PROXY value is " foo.com , bar.com ".
        Steps:
            1. Call _parse_no_proxy with that value.
        Expected results:
            - ["foo.com", "bar.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy(" foo.com , bar.com ")

        # Assert
        assert result == ["foo.com", "bar.com"]

    def test_lowercases_entries(self):
        """Entries are normalised to lowercase.

        Pre-conditions:
            - The NO_PROXY value is "Example.COM".
        Steps:
            1. Call _parse_no_proxy("Example.COM").
        Expected results:
            - ["example.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("Example.COM")

        # Assert
        assert result == ["example.com"]

    def test_strips_leading_dot(self):
        """A leading dot on an entry is removed.

        Pre-conditions:
            - The NO_PROXY value is ".example.com".
        Steps:
            1. Call _parse_no_proxy(".example.com").
        Expected results:
            - ["example.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy(".example.com")

        # Assert
        assert result == ["example.com"]

    def test_preserves_bare_asterisk(self):
        """A bare "*" wildcard is kept as-is.

        Pre-conditions:
            - The NO_PROXY value is "*".
        Steps:
            1. Call _parse_no_proxy("*").
        Expected results:
            - ["*"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("*")

        # Assert
        assert result == ["*"]

    def test_skips_empty_entries_from_stray_commas(self):
        """Empty entries produced by stray commas are dropped.

        Pre-conditions:
            - The NO_PROXY value is "foo.com,,bar.com," (double and trailing comma).
        Steps:
            1. Call _parse_no_proxy with that value.
        Expected results:
            - ["foo.com", "bar.com"] is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_no_proxy("foo.com,,bar.com,")

        # Assert
        assert result == ["foo.com", "bar.com"]


# ─────────────────────────────────────────────
# _hostname_bypasses_proxy
# ─────────────────────────────────────────────


class TestHostnameBypassesProxy:
    def test_empty_list_returns_false(self):
        """No NO_PROXY entries means nothing bypasses the proxy.

        Pre-conditions:
            - The no_proxy list is empty.
        Steps:
            1. Call _hostname_bypasses_proxy("example.com", []).
        Expected results:
            - False is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _hostname_bypasses_proxy("example.com", [])

        # Assert
        assert result is False

    def test_exact_match(self):
        """A hostname equal to an entry bypasses the proxy.

        Pre-conditions:
            - no_proxy is ["example.com"].
        Steps:
            1. Call _hostname_bypasses_proxy("example.com", no_proxy).
        Expected results:
            - True is returned.
        """
        # Arrange
        no_proxy = ["example.com"]

        # Act
        result = _hostname_bypasses_proxy("example.com", no_proxy)

        # Assert
        assert result is True

    def test_subdomain_suffix_match(self):
        """A subdomain of an entry bypasses the proxy.

        Pre-conditions:
            - no_proxy is ["example.com"].
        Steps:
            1. Call _hostname_bypasses_proxy("www.example.com", no_proxy).
        Expected results:
            - True is returned.
        """
        # Arrange
        no_proxy = ["example.com"]

        # Act
        result = _hostname_bypasses_proxy("www.example.com", no_proxy)

        # Assert
        assert result is True

    def test_unrelated_host_returns_false(self):
        """A host unrelated to every entry does not bypass the proxy.

        Pre-conditions:
            - no_proxy is ["example.com"].
        Steps:
            1. Call _hostname_bypasses_proxy("other.com", no_proxy).
        Expected results:
            - False is returned.
        """
        # Arrange
        no_proxy = ["example.com"]

        # Act
        result = _hostname_bypasses_proxy("other.com", no_proxy)

        # Assert
        assert result is False

    def test_suffix_without_dot_does_not_match(self):
        """A mere string suffix (no dot boundary) does not match.

        Pre-conditions:
            - no_proxy is ["example.com"].
        Steps:
            1. Call _hostname_bypasses_proxy("notexample.com", no_proxy).
        Expected results:
            - False is returned.
        """
        # Arrange
        no_proxy = ["example.com"]

        # Act
        result = _hostname_bypasses_proxy("notexample.com", no_proxy)

        # Assert
        assert result is False

    def test_case_insensitive(self):
        """Hostname matching ignores letter case of the hostname.

        Pre-conditions:
            - no_proxy is ["example.com"].
        Steps:
            1. Call _hostname_bypasses_proxy("WWW.EXAMPLE.COM", no_proxy).
        Expected results:
            - True is returned.
        """
        # Arrange
        no_proxy = ["example.com"]

        # Act
        result = _hostname_bypasses_proxy("WWW.EXAMPLE.COM", no_proxy)

        # Assert
        assert result is True

    def test_bare_asterisk_matches_everything(self):
        """A "*" entry bypasses the proxy for any hostname.

        Pre-conditions:
            - no_proxy is ["*"].
        Steps:
            1. Call _hostname_bypasses_proxy("anything.at.all", no_proxy).
        Expected results:
            - True is returned.
        """
        # Arrange
        no_proxy = ["*"]

        # Act
        result = _hostname_bypasses_proxy("anything.at.all", no_proxy)

        # Assert
        assert result is True

    def test_matches_across_multi_entry_list(self):
        """With several entries, only hosts matching one of them bypass.

        Pre-conditions:
            - no_proxy is ["foo.com", "bar.com"].
        Steps:
            1. Call _hostname_bypasses_proxy for "bar.com".
            2. Call _hostname_bypasses_proxy for "baz.com".
        Expected results:
            - "bar.com" returns True.
            - "baz.com" returns False.
        """
        # Arrange
        no_proxy = ["foo.com", "bar.com"]

        # Act
        matching = _hostname_bypasses_proxy("bar.com", no_proxy)
        non_matching = _hostname_bypasses_proxy("baz.com", no_proxy)

        # Assert
        assert matching is True
        assert non_matching is False


# ─────────────────────────────────────────────
# _parse_proxy_host_port
# ─────────────────────────────────────────────


class TestParseProxyHostPort:
    def test_parses_host_and_port(self):
        """Host and explicit port are extracted from a proxy URL.

        Pre-conditions:
            - The proxy URL is "http://proxy:3128".
        Steps:
            1. Call _parse_proxy_host_port with that URL.
        Expected results:
            - ("proxy", 3128) is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_proxy_host_port("http://proxy:3128")

        # Assert
        assert result == ("proxy", 3128)

    def test_defaults_port_when_unspecified(self):
        """Port 80 is used when the proxy URL has no port.

        Pre-conditions:
            - The proxy URL is "http://proxy".
        Steps:
            1. Call _parse_proxy_host_port with that URL.
        Expected results:
            - ("proxy", 80) is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_proxy_host_port("http://proxy")

        # Assert
        assert result == ("proxy", 80)

    def test_ignores_scheme(self):
        """The URL scheme does not affect the parsed host and port.

        Pre-conditions:
            - The proxy URL is "https://proxy:3128".
        Steps:
            1. Call _parse_proxy_host_port with that URL.
        Expected results:
            - ("proxy", 3128) is returned.
        """
        # Arrange: nothing to set up.

        # Act
        result = _parse_proxy_host_port("https://proxy:3128")

        # Assert
        assert result == ("proxy", 3128)

    def test_raises_connection_error_when_no_host(self):
        """A URL without a scheme (no parsable host) is rejected.

        Pre-conditions:
            - The proxy URL is "proxy:3128" (no "//" so no host is parsed).
        Steps:
            1. Call _parse_proxy_host_port with that URL.
        Expected results:
            - ConnectionError is raised.
        """
        # Arrange: nothing to set up.

        # Act / Assert
        try:
            _parse_proxy_host_port("proxy:3128")
            assert False, "expected ConnectionError"
        except ConnectionError:
            pass


# ─────────────────────────────────────────────
# _connect_via_proxy
# ─────────────────────────────────────────────


def _fake_proxy_pair(response: bytes | None = None):
    """Return a (reader, writer) pair simulating a proxy connection."""
    reader = asyncio.StreamReader()
    if response is not None:
        reader.feed_data(response)
    reader.feed_eof()
    writer = MagicMock()
    writer.write = MagicMock()
    writer.drain = AsyncMock()
    writer.close = MagicMock()
    return reader, writer


class TestConnectViaProxy:
    def test_successful_connect_returns_reader_and_writer(self):
        """A 200 reply from the proxy yields the proxy's reader and writer.

        Pre-conditions:
            - asyncio.open_connection is patched to return a fake pair whose
              reader holds "HTTP/1.1 200 Connection established".
        Steps:
            1. Call _connect_via_proxy("proxy", 3128, "example.com", 443).
        Expected results:
            - The returned reader and writer are the fake pair's objects.
        """

        async def _test():
            # Arrange
            reader, writer = _fake_proxy_pair(
                b"HTTP/1.1 200 Connection established\r\n\r\n"
            )
            with patch(
                "asyncio.open_connection", AsyncMock(return_value=(reader, writer))
            ):
                # Act
                result_r, result_w = await _connect_via_proxy(
                    "proxy", 3128, "example.com", 443
                )

            # Assert
            assert result_r is reader
            assert result_w is writer

        asyncio.run(_test())

    def test_writes_correct_connect_request_bytes(self):
        """The CONNECT request sent to the proxy is exactly formed.

        Pre-conditions:
            - asyncio.open_connection is patched to return a fake pair with a
              200 reply.
        Steps:
            1. Call _connect_via_proxy("proxy", 3128, "example.com", 443).
        Expected results:
            - writer.write was called once with
              b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n".
        """

        async def _test():
            # Arrange
            reader, writer = _fake_proxy_pair(
                b"HTTP/1.1 200 Connection established\r\n\r\n"
            )
            with patch(
                "asyncio.open_connection", AsyncMock(return_value=(reader, writer))
            ):
                # Act
                await _connect_via_proxy("proxy", 3128, "example.com", 443)

            # Assert
            writer.write.assert_called_once_with(
                b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
            )

        asyncio.run(_test())

    def test_connects_to_proxy_host_and_port_not_target(self):
        """The TCP connection is opened to the proxy, not the target.

        Pre-conditions:
            - asyncio.open_connection is replaced by a mock returning a fake
              pair with a 200 reply.
        Steps:
            1. Call _connect_via_proxy("proxy", 3128, "example.com", 443).
        Expected results:
            - open_connection was called once with ("proxy", 3128).
        """

        async def _test():
            # Arrange
            reader, writer = _fake_proxy_pair(
                b"HTTP/1.1 200 Connection established\r\n\r\n"
            )
            mock_open = AsyncMock(return_value=(reader, writer))
            with patch("asyncio.open_connection", mock_open):
                # Act
                await _connect_via_proxy("proxy", 3128, "example.com", 443)

            # Assert
            mock_open.assert_called_once_with("proxy", 3128)

        asyncio.run(_test())

    def test_non_200_response_raises_and_closes_writer(self):
        """A non-200 proxy reply raises ConnectionError and closes the writer.

        Pre-conditions:
            - asyncio.open_connection is patched to return a fake pair whose
              reader holds "HTTP/1.1 403 Forbidden".
        Steps:
            1. Call _connect_via_proxy("proxy", 3128, "example.com", 443).
        Expected results:
            - ConnectionError is raised.
            - writer.close was called once.
        """

        async def _test():
            # Arrange
            reader, writer = _fake_proxy_pair(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            with patch(
                "asyncio.open_connection", AsyncMock(return_value=(reader, writer))
            ):
                # Act / Assert
                try:
                    await _connect_via_proxy("proxy", 3128, "example.com", 443)
                    assert False, "expected ConnectionError"
                except ConnectionError:
                    pass

            # Assert
            writer.close.assert_called_once()

        asyncio.run(_test())

    def test_malformed_truncated_response_raises_connection_error(self):
        """A truncated proxy reply raises ConnectionError.

        Pre-conditions:
            - asyncio.open_connection is patched to return a fake pair whose
              reader holds b"HTTP/1.1 200 " with no terminating blank line,
              followed by EOF.
        Steps:
            1. Call _connect_via_proxy("proxy", 3128, "example.com", 443).
        Expected results:
            - ConnectionError is raised.
        """

        async def _test():
            # Arrange
            reader, writer = _fake_proxy_pair(
                b"HTTP/1.1 200 "
            )  # no terminating \r\n\r\n, then EOF
            with patch(
                "asyncio.open_connection", AsyncMock(return_value=(reader, writer))
            ):
                # Act / Assert
                try:
                    await _connect_via_proxy("proxy", 3128, "example.com", 443)
                    assert False, "expected ConnectionError"
                except ConnectionError:
                    pass

        asyncio.run(_test())


# ─────────────────────────────────────────────
# open_upstream_connection
# ─────────────────────────────────────────────


class TestOpenUpstreamConnection:
    def test_connects_directly_when_no_proxy_configured(self):
        """With no proxy configured, the connection goes straight to the target.

        Pre-conditions:
            - proxy_config.PROXY_URL is None (restored afterwards).
            - asyncio.open_connection is mocked to raise ConnectionRefusedError.
        Steps:
            1. Call open_upstream_connection("example.com", 443), swallowing
               the ConnectionRefusedError.
        Expected results:
            - open_connection was called once with ("example.com", 443).
        """

        async def _test():
            original_proxy_url = proxy_config.PROXY_URL
            try:
                # Arrange
                proxy_config.PROXY_URL = None
                mock_open = AsyncMock(
                    side_effect=ConnectionRefusedError("no server in test")
                )
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    try:
                        await open_upstream_connection("example.com", 443)
                    except ConnectionRefusedError:
                        pass
                # Assert
                mock_open.assert_called_once_with("example.com", 443)
            finally:
                proxy_config.PROXY_URL = original_proxy_url

        asyncio.run(_test())

    def test_connects_directly_when_hostname_bypassed(self):
        """A hostname listed in NO_PROXY is connected to directly.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128" and NO_PROXY is ["example.com"]
              (both restored afterwards).
            - asyncio.open_connection is mocked to raise ConnectionRefusedError.
        Steps:
            1. Call open_upstream_connection("example.com", 443), swallowing
               the ConnectionRefusedError.
        Expected results:
            - open_connection was called once with ("example.com", 443),
              i.e. the proxy was not used.
        """

        async def _test():
            original_proxy_url, original_no_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = ["example.com"]
                mock_open = AsyncMock(
                    side_effect=ConnectionRefusedError("no server in test")
                )
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    try:
                        await open_upstream_connection("example.com", 443)
                    except ConnectionRefusedError:
                        pass
                # Assert
                mock_open.assert_called_once_with("example.com", 443)
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy

        asyncio.run(_test())

    def test_routes_through_proxy_when_configured_and_not_bypassed(self):
        """With a proxy configured and no bypass, the proxy is dialled.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128" and NO_PROXY is empty (both
              restored afterwards).
            - asyncio.open_connection is mocked to return a fake pair with a
              200 reply.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - open_connection was called once with ("proxy", 3128).
        """

        async def _test():
            original_proxy_url, original_no_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                reader, writer = _fake_proxy_pair(
                    b"HTTP/1.1 200 Connection established\r\n\r\n"
                )
                mock_open = AsyncMock(return_value=(reader, writer))
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    await open_upstream_connection("example.com", 443)
                # Assert
                mock_open.assert_called_once_with("proxy", 3128)
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy

        asyncio.run(_test())

    def test_propagates_connect_error_when_proxy_refuses(self):
        """A proxy refusal (403) surfaces as ConnectionError.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128" and NO_PROXY is empty (both
              restored afterwards).
            - asyncio.open_connection returns a fake pair replying 403 Forbidden.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - ConnectionError is raised to the caller.
        """

        async def _test():
            original_proxy_url, original_no_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                reader, writer = _fake_proxy_pair(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                with patch(
                    "asyncio.open_connection", AsyncMock(return_value=(reader, writer))
                ):
                    # Act / Assert
                    try:
                        await open_upstream_connection("example.com", 443)
                        assert False, "expected ConnectionError"
                    except ConnectionError:
                        pass
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy

        asyncio.run(_test())

    def test_falls_back_to_direct_when_auto_proxy_enabled_and_proxy_unresolvable(self):
        """With AUTO_PROXY on, a DNS failure for the proxy falls back to direct.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - asyncio.open_connection raises socket.gaierror for host "proxy"
              and returns a fake pair for any other host.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - No exception is raised.
            - The last open_connection call was ("example.com", 443).
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = True

                async def fake_open_connection(host, port):
                    if host == "proxy":
                        raise socket.gaierror("Name or service not known")
                    return _fake_proxy_pair()

                mock_open = AsyncMock(side_effect=fake_open_connection)
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    await open_upstream_connection("example.com", 443)
                # Assert
                mock_open.assert_called_with("example.com", 443)
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())

    def test_does_not_fall_back_when_auto_proxy_disabled(self):
        """With AUTO_PROXY off, a proxy DNS failure is propagated.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is False (all restored afterwards).
            - asyncio.open_connection raises socket.gaierror.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - socket.gaierror is raised; no direct fallback happens.
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = False
                mock_open = AsyncMock(
                    side_effect=socket.gaierror("Name or service not known")
                )
                with patch("asyncio.open_connection", mock_open):
                    # Act / Assert
                    try:
                        await open_upstream_connection("example.com", 443)
                        assert False, "expected socket.gaierror"
                    except socket.gaierror:
                        pass
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())

    def test_does_not_fall_back_for_non_dns_errors_when_auto_proxy_enabled(self):
        """With AUTO_PROXY on, only DNS errors trigger fallback; others propagate.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - asyncio.open_connection raises ConnectionRefusedError.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - ConnectionRefusedError is raised to the caller.
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = True
                mock_open = AsyncMock(
                    side_effect=ConnectionRefusedError("no server in test")
                )
                with patch("asyncio.open_connection", mock_open):
                    # Act / Assert
                    try:
                        await open_upstream_connection("example.com", 443)
                        assert False, "expected ConnectionRefusedError"
                    except ConnectionRefusedError:
                        pass
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())

    def test_skips_proxy_when_recently_found_unresolvable(self):
        """While the unresolvable-proxy window is active, the proxy is skipped.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - _proxy_unresolvable_until is 100 seconds in the future.
            - asyncio.open_connection returns a fake pair.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - open_connection was called once, with ("example.com", 443).
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = True
                proxy_config._proxy_unresolvable_until = time.monotonic() + 100

                mock_open = AsyncMock(return_value=_fake_proxy_pair())
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    await open_upstream_connection("example.com", 443)
                # Assert
                mock_open.assert_called_once_with("example.com", 443)
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())

    def test_retries_proxy_after_recheck_window_elapses(self):
        """Once the unresolvable window has expired, the proxy is tried again.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - _proxy_unresolvable_until is 0.0 (expired; set by the autouse
              fixture).
            - asyncio.open_connection returns a fake pair with a 200 reply.
        Steps:
            1. Call open_upstream_connection("example.com", 443).
        Expected results:
            - open_connection was called once with ("proxy", 3128).
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = True
                # _proxy_unresolvable_until is 0.0 via the autouse fixture, i.e. already expired.

                reader, writer = _fake_proxy_pair(
                    b"HTTP/1.1 200 Connection established\r\n\r\n"
                )
                mock_open = AsyncMock(return_value=(reader, writer))
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    await open_upstream_connection("example.com", 443)
                # Assert
                mock_open.assert_called_once_with("proxy", 3128)
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())

    def test_gaierror_sets_recheck_window(self):
        """A proxy DNS failure records a recheck window of the configured length.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - asyncio.open_connection raises socket.gaierror for host "proxy"
              and returns a fake pair otherwise.
        Steps:
            1. Record the current monotonic time.
            2. Call open_upstream_connection("example.com", 443).
        Expected results:
            - _proxy_unresolvable_until is within 1 second of
              (start time + AUTO_PROXY_RECHECK_SECONDS).
        """

        async def _test():
            original_proxy_url, original_no_proxy, original_auto_proxy = (
                proxy_config.PROXY_URL,
                proxy_config.NO_PROXY,
                proxy_config.AUTO_PROXY,
            )
            try:
                # Arrange
                proxy_config.PROXY_URL = "http://proxy:3128"
                proxy_config.NO_PROXY = []
                proxy_config.AUTO_PROXY = True

                async def fake_open_connection(host, port):
                    if host == "proxy":
                        raise socket.gaierror("Name or service not known")
                    return _fake_proxy_pair()

                mock_open = AsyncMock(side_effect=fake_open_connection)
                before = time.monotonic()
                with patch("asyncio.open_connection", mock_open):
                    # Act
                    await open_upstream_connection("example.com", 443)
                # Assert
                expected = before + proxy_config.AUTO_PROXY_RECHECK_SECONDS
                assert (
                    expected - 1
                    <= proxy_config._proxy_unresolvable_until
                    <= expected + 1
                )
            finally:
                proxy_config.PROXY_URL = original_proxy_url
                proxy_config.NO_PROXY = original_no_proxy
                proxy_config.AUTO_PROXY = original_auto_proxy

        asyncio.run(_test())


# ─────────────────────────────────────────────
# _proxy_cache_valid / _record_proxy_unresolvable
# ─────────────────────────────────────────────


class TestProxyCacheValid:
    def test_false_when_auto_proxy_disabled_even_with_active_window(self):
        """The cache is never valid when AUTO_PROXY is disabled.

        Pre-conditions:
            - AUTO_PROXY is False (restored afterwards).
            - _proxy_unresolvable_until is 100 seconds in the future.
        Steps:
            1. Call _proxy_cache_valid().
        Expected results:
            - False is returned.
        """
        original_auto_proxy = proxy_config.AUTO_PROXY
        try:
            # Arrange
            proxy_config.AUTO_PROXY = False
            proxy_config._proxy_unresolvable_until = time.monotonic() + 100

            # Act
            result = _proxy_cache_valid()

            # Assert
            assert result is False
        finally:
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_false_when_window_expired(self):
        """The cache is not valid once the window has passed.

        Pre-conditions:
            - AUTO_PROXY is True (restored afterwards).
            - _proxy_unresolvable_until is 1 second in the past.
        Steps:
            1. Call _proxy_cache_valid().
        Expected results:
            - False is returned.
        """
        original_auto_proxy = proxy_config.AUTO_PROXY
        try:
            # Arrange
            proxy_config.AUTO_PROXY = True
            proxy_config._proxy_unresolvable_until = time.monotonic() - 1

            # Act
            result = _proxy_cache_valid()

            # Assert
            assert result is False
        finally:
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_true_when_auto_proxy_enabled_and_window_active(self):
        """The cache is valid when AUTO_PROXY is on and the window is active.

        Pre-conditions:
            - AUTO_PROXY is True (restored afterwards).
            - _proxy_unresolvable_until is 100 seconds in the future.
        Steps:
            1. Call _proxy_cache_valid().
        Expected results:
            - True is returned.
        """
        original_auto_proxy = proxy_config.AUTO_PROXY
        try:
            # Arrange
            proxy_config.AUTO_PROXY = True
            proxy_config._proxy_unresolvable_until = time.monotonic() + 100

            # Act
            result = _proxy_cache_valid()

            # Assert
            assert result is True
        finally:
            proxy_config.AUTO_PROXY = original_auto_proxy


class TestRecordProxyUnresolvable:
    def test_sets_recheck_window(self):
        """Recording an unresolvable proxy sets the recheck deadline.

        Pre-conditions:
            - _proxy_unresolvable_until is 0.0 (reset by the autouse fixture).
        Steps:
            1. Record the current monotonic time.
            2. Call _record_proxy_unresolvable with a socket.gaierror.
        Expected results:
            - _proxy_unresolvable_until is within 1 second of
              (start time + AUTO_PROXY_RECHECK_SECONDS).
        """
        # Arrange
        before = time.monotonic()

        # Act
        _record_proxy_unresolvable(
            "proxy", "example.com", socket.gaierror("Name or service not known")
        )

        # Assert
        expected = before + proxy_config.AUTO_PROXY_RECHECK_SECONDS
        assert expected - 1 <= proxy_config._proxy_unresolvable_until <= expected + 1


# ─────────────────────────────────────────────
# open_upstream_http_connection
# ─────────────────────────────────────────────


class TestOpenUpstreamHttpConnection:
    def test_connects_directly_when_no_proxy_configured(self):
        """With no proxy configured, a direct HTTPConnection is made.

        Pre-conditions:
            - PROXY_URL is None (restored afterwards).
            - http.client.HTTPConnection is patched with a MagicMock.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - HTTPConnection was created once with ("example.com", 80, timeout=30).
            - The returned target is "/foo".
            - connect() was not called eagerly.
        """
        original_proxy_url = proxy_config.PROXY_URL
        try:
            # Arrange
            proxy_config.PROXY_URL = None
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            mock_cls.assert_called_once_with("example.com", 80, timeout=30)
            assert target == "/foo"
            conn.connect.assert_not_called()
        finally:
            proxy_config.PROXY_URL = original_proxy_url

    def test_connects_directly_when_hostname_bypassed(self):
        """A NO_PROXY hostname gets a direct HTTPConnection.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128" and NO_PROXY is ["example.com"]
              (both restored afterwards).
            - http.client.HTTPConnection is patched with a MagicMock.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - HTTPConnection was created once with ("example.com", 80, timeout=30).
            - The returned target is "/foo".
            - connect() was not called eagerly.
        """
        original_proxy_url, original_no_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = ["example.com"]
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            mock_cls.assert_called_once_with("example.com", 80, timeout=30)
            assert target == "/foo"
            conn.connect.assert_not_called()
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy

    def test_proxied_absolute_uri_default_port(self):
        """Via a proxy, the request target is an absolute URI (default port omitted).

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is False (all restored afterwards).
            - http.client.HTTPConnection is patched with a MagicMock.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - HTTPConnection was created once with ("proxy", 3128, timeout=30).
            - The returned target is "http://example.com/foo".
            - connect() was not called eagerly.
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = False
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            mock_cls.assert_called_once_with("proxy", 3128, timeout=30)
            assert target == "http://example.com/foo"
            conn.connect.assert_not_called()
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_proxied_absolute_uri_nondefault_port(self):
        """Via a proxy, a non-default target port appears in the absolute URI.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is False (all restored afterwards).
            - http.client.HTTPConnection is patched with a MagicMock.
        Steps:
            1. Call open_upstream_http_connection("example.com", 8080, "/foo").
        Expected results:
            - HTTPConnection was created once with ("proxy", 3128, timeout=30).
            - The returned target is "http://example.com:8080/foo".
            - connect() was not called eagerly.
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = False
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                conn, target = open_upstream_http_connection(
                    "example.com", 8080, "/foo"
                )
            # Assert
            mock_cls.assert_called_once_with("proxy", 3128, timeout=30)
            assert target == "http://example.com:8080/foo"
            conn.connect.assert_not_called()
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    @pytest.mark.parametrize("path", ["@evil.com/x", ".evil.com/x", "?@evil.com/x", ""])
    def test_proxied_rejects_path_not_starting_with_slash(self, path):
        """Defence in depth: the URI builder refuses a path that could alter the authority.

        open_upstream_http_connection builds "http://<hostname>[:port]<path>" for
        the upstream proxy. If path does not start with "/" (the three known exploit
        forms such as "@host", ".host" or "?@host", or an empty path), concatenation can turn the
        hostname into userinfo or extend it. This test calls the function directly,
        independent of the HTTP handler, and expects ValueError so that no caller
        can reintroduce the bypass even if its own validation is missed.
        HTTPConnection is mocked, so no network access happens.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is False (all restored afterwards).
            - http.client.HTTPConnection is patched with a MagicMock.
            - Parametrized over path: "@evil.com/x", ".evil.com/x",
              "?@evil.com/x" and "".
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, path).
        Expected results:
            - ValueError is raised for every parametrized path.
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = False
            with (
                patch("http.client.HTTPConnection", MagicMock()),
                pytest.raises(ValueError),
            ):
                # Act / Assert: pytest.raises asserts the ValueError.
                open_upstream_http_connection("example.com", 80, path)
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_auto_proxy_skips_proxy_when_recently_unresolvable(self):
        """With AUTO_PROXY on and an active window, the proxy is bypassed.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - _proxy_unresolvable_until is 100 seconds in the future.
            - http.client.HTTPConnection is patched with a MagicMock.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - HTTPConnection was created once with ("example.com", 80, timeout=30).
            - The returned target is "/foo".
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = True
            proxy_config._proxy_unresolvable_until = time.monotonic() + 100
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                _conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            mock_cls.assert_called_once_with("example.com", 80, timeout=30)
            assert target == "/foo"
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_auto_proxy_success_connects_eagerly_and_returns_proxy_uri(self):
        """With AUTO_PROXY on and a reachable proxy, connect() is called eagerly.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - _proxy_unresolvable_until is 0.0 (expired; autouse fixture).
            - http.client.HTTPConnection is patched with a MagicMock whose
              connect() succeeds.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - HTTPConnection was created once with ("proxy", 3128, timeout=30).
            - connect() was called once.
            - The returned target is "http://example.com/foo".
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = True
            # _proxy_unresolvable_until is 0.0 via the autouse fixture, i.e. already expired.
            mock_cls = MagicMock()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            mock_cls.assert_called_once_with("proxy", 3128, timeout=30)
            conn.connect.assert_called_once()
            assert target == "http://example.com/foo"
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_auto_proxy_gaierror_falls_back_and_caches(self):
        """A proxy DNS failure falls back to direct and records the recheck window.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - HTTPConnection is patched so connect() on the "proxy" host raises
              socket.gaierror; other hosts connect normally.
        Steps:
            1. Record the current monotonic time.
            2. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - The returned target is "/foo" (direct request).
            - The last HTTPConnection call was ("example.com", 80, timeout=30).
            - _proxy_unresolvable_until is within 1 second of
              (start time + AUTO_PROXY_RECHECK_SECONDS).
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = True

            def fake_http_connection(host, port, timeout=30):
                conn = MagicMock()
                if host == "proxy":
                    conn.connect.side_effect = socket.gaierror(
                        "Name or service not known"
                    )
                return conn

            mock_cls = MagicMock(side_effect=fake_http_connection)
            before = time.monotonic()
            with patch("http.client.HTTPConnection", mock_cls):
                # Act
                _conn, target = open_upstream_http_connection("example.com", 80, "/foo")
            # Assert
            assert target == "/foo"
            mock_cls.assert_called_with("example.com", 80, timeout=30)
            expected = before + proxy_config.AUTO_PROXY_RECHECK_SECONDS
            assert (
                expected - 1 <= proxy_config._proxy_unresolvable_until <= expected + 1
            )
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy

    def test_does_not_fall_back_for_non_gaierror_when_auto_proxy_enabled(self):
        """With AUTO_PROXY on, non-DNS connect errors propagate without fallback.

        Pre-conditions:
            - PROXY_URL is "http://proxy:3128", NO_PROXY is empty, AUTO_PROXY
              is True (all restored afterwards).
            - HTTPConnection is patched so connect() raises
              ConnectionRefusedError.
        Steps:
            1. Call open_upstream_http_connection("example.com", 80, "/foo").
        Expected results:
            - ConnectionRefusedError is raised to the caller.
        """
        original_proxy_url, original_no_proxy, original_auto_proxy = (
            proxy_config.PROXY_URL,
            proxy_config.NO_PROXY,
            proxy_config.AUTO_PROXY,
        )
        try:
            # Arrange
            proxy_config.PROXY_URL = "http://proxy:3128"
            proxy_config.NO_PROXY = []
            proxy_config.AUTO_PROXY = True

            def fake_http_connection(host, port, timeout=30):
                conn = MagicMock()
                conn.connect.side_effect = ConnectionRefusedError("no proxy in test")
                return conn

            mock_cls = MagicMock(side_effect=fake_http_connection)
            with patch("http.client.HTTPConnection", mock_cls):
                # Act / Assert
                try:
                    open_upstream_http_connection("example.com", 80, "/foo")
                    assert False, "expected ConnectionRefusedError"
                except ConnectionRefusedError:
                    pass
        finally:
            proxy_config.PROXY_URL = original_proxy_url
            proxy_config.NO_PROXY = original_no_proxy
            proxy_config.AUTO_PROXY = original_auto_proxy


# ─────────────────────────────────────────────
# PROXY_URL env var loading
# ─────────────────────────────────────────────


class TestProxyUrlEnvVar:
    def test_module_loads_proxy_url_from_env(self, monkeypatch):
        """The module reads PROXY_URL from HTTPS_PROXY at import time.

        Pre-conditions:
            - All proxy variables are cleared, then HTTPS_PROXY is set to
              "http://proxy:3128" via monkeypatch.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.PROXY_URL equals "http://proxy:3128".
            - The proxy variables are cleared and the module reloaded again
              afterwards to avoid leaking state.
        """
        # Arrange
        for var in _ALL_PROXY_VARS:
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")

        # Act
        importlib.reload(proxy_config)

        # Assert
        try:
            assert proxy_config.PROXY_URL == "http://proxy:3128"
        finally:
            for var in _ALL_PROXY_VARS:
                monkeypatch.delenv(var, raising=False)
            importlib.reload(proxy_config)

    def test_module_defaults_proxy_url_to_none_when_unset(self, monkeypatch):
        """PROXY_URL is None when no proxy variable is set.

        Pre-conditions:
            - All proxy variables are cleared from the environment.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.PROXY_URL is None.
        """
        # Arrange
        for var in _ALL_PROXY_VARS:
            monkeypatch.delenv(var, raising=False)

        # Act
        importlib.reload(proxy_config)

        # Assert
        assert proxy_config.PROXY_URL is None


# ─────────────────────────────────────────────
# NO_PROXY env var loading
# ─────────────────────────────────────────────


class TestNoProxyEnvVar:
    def test_module_loads_no_proxy_from_env(self, monkeypatch):
        """The module parses NO_PROXY from the environment at import time.

        Pre-conditions:
            - NO_PROXY variables are cleared, then NO_PROXY is set to
              "example.com,internal.net" via monkeypatch.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.NO_PROXY equals ["example.com", "internal.net"].
            - The variables are cleared and the module reloaded again
              afterwards to avoid leaking state.
        """
        # Arrange
        for var in _ALL_NO_PROXY_VARS:
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("NO_PROXY", "example.com,internal.net")

        # Act
        importlib.reload(proxy_config)

        # Assert
        try:
            assert proxy_config.NO_PROXY == ["example.com", "internal.net"]
        finally:
            for var in _ALL_NO_PROXY_VARS:
                monkeypatch.delenv(var, raising=False)
            importlib.reload(proxy_config)

    def test_module_defaults_no_proxy_to_empty_list_when_unset(self, monkeypatch):
        """NO_PROXY is an empty list when no variable is set.

        Pre-conditions:
            - NO_PROXY and no_proxy are cleared from the environment.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.NO_PROXY is [].
        """
        # Arrange
        for var in _ALL_NO_PROXY_VARS:
            monkeypatch.delenv(var, raising=False)

        # Act
        importlib.reload(proxy_config)

        # Assert
        assert proxy_config.NO_PROXY == []


# ─────────────────────────────────────────────
# AUTO_PROXY env var loading
# ─────────────────────────────────────────────


class TestAutoProxyEnvVar:
    def test_module_loads_auto_proxy_from_env(self, monkeypatch):
        """The module reads the AUTO_PROXY flag from the environment at import time.

        Pre-conditions:
            - AUTO_PROXY=true is set via monkeypatch.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.AUTO_PROXY is True.
            - The variable is removed and the module reloaded again afterwards
              to avoid leaking state.
        """
        # Arrange
        monkeypatch.setenv("AUTO_PROXY", "true")

        # Act
        importlib.reload(proxy_config)

        # Assert
        try:
            assert proxy_config.AUTO_PROXY is True
        finally:
            monkeypatch.delenv("AUTO_PROXY", raising=False)
            importlib.reload(proxy_config)

    def test_module_defaults_auto_proxy_to_false_when_unset(self, monkeypatch):
        """AUTO_PROXY is False when the variable is unset.

        Pre-conditions:
            - AUTO_PROXY is removed from the environment.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.AUTO_PROXY is False.
        """
        # Arrange
        monkeypatch.delenv("AUTO_PROXY", raising=False)

        # Act
        importlib.reload(proxy_config)

        # Assert
        assert proxy_config.AUTO_PROXY is False


# ─────────────────────────────────────────────
# AUTO_PROXY_RECHECK_SECONDS env var loading
# ─────────────────────────────────────────────


class TestAutoProxyRecheckSecondsEnvVar:
    def test_module_loads_auto_proxy_recheck_seconds_from_env(self, monkeypatch):
        """The module reads AUTO_PROXY_RECHECK_SECONDS from the environment.

        Pre-conditions:
            - AUTO_PROXY_RECHECK_SECONDS=45 is set via monkeypatch.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.AUTO_PROXY_RECHECK_SECONDS equals 45.
            - The variable is removed and the module reloaded again afterwards
              to avoid leaking state.
        """
        # Arrange
        monkeypatch.setenv("AUTO_PROXY_RECHECK_SECONDS", "45")

        # Act
        importlib.reload(proxy_config)

        # Assert
        try:
            assert proxy_config.AUTO_PROXY_RECHECK_SECONDS == 45
        finally:
            monkeypatch.delenv("AUTO_PROXY_RECHECK_SECONDS", raising=False)
            importlib.reload(proxy_config)

    def test_module_defaults_auto_proxy_recheck_seconds_to_30_when_unset(
        self, monkeypatch
    ):
        """AUTO_PROXY_RECHECK_SECONDS defaults to 30 when unset.

        Pre-conditions:
            - AUTO_PROXY_RECHECK_SECONDS is removed from the environment.
        Steps:
            1. Reload the proxy_config module.
        Expected results:
            - proxy_config.AUTO_PROXY_RECHECK_SECONDS equals 30.
        """
        # Arrange
        monkeypatch.delenv("AUTO_PROXY_RECHECK_SECONDS", raising=False)

        # Act
        importlib.reload(proxy_config)

        # Assert
        assert proxy_config.AUTO_PROXY_RECHECK_SECONDS == 30
