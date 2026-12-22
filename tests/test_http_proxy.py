"""Tests for wonderwall static file server (wonderwall/static.py).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

import logging
import re
import socket
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPMessage
from unittest.mock import MagicMock, patch

import pytest
import requests

import wonderwall.http_proxy as static_module
from tests.helpers import make_config
from wonderwall.http_proxy import HttpProxyHandler, strip_hop_by_hop_headers

# ─────────────────────────────────────────────
# HttpProxyHandler
# ─────────────────────────────────────────────


class TestHttpProxyHandler:
    def test_log_message_delegates_to_log(self):
        """log_message forwards to the module logger with a request-id prefix.

        Pre-conditions:
            - A handler mock (spec=HttpProxyHandler) with request_id "reqid"
              and address_string() returning "1.2.3.4".
            - The module-level `log` is patched.
        Steps:
            1. Call HttpProxyHandler.log_message(handler, "%s %s", "GET", "/index.html").
        Expected results:
            - log.info is called once with
              ("[%s] HTTP %s %s", "reqid", "1.2.3.4", "GET /index.html").
        """
        # Arrange
        handler = MagicMock(spec=HttpProxyHandler)
        handler.request_id = "reqid"
        handler.address_string = MagicMock(return_value="1.2.3.4")

        # Act
        with patch.object(static_module, "log") as mock_log:
            HttpProxyHandler.log_message(handler, "%s %s", "GET", "/index.html")

        # Assert
        mock_log.info.assert_called_once_with(
            "[%s] HTTP %s %s", "reqid", "1.2.3.4", "GET /index.html"
        )

    def test_proxy_request_delegates_to_proxy_config_open_upstream_http_connection(
        self,
    ):
        """_proxy_request opens its upstream connection via proxy_config.

        Pre-conditions:
            - A handler mock with path "/proxied.txt", Host header
              "example.com:8080" and a mock wfile.
            - proxy_config.open_upstream_http_connection is mocked to return a
              fake connection and the URL "http://example.com:8080/proxied.txt".
            - The fake connection answers 200 with body "hello".
        Steps:
            1. Call HttpProxyHandler._proxy_request(handler, "GET").
        Expected results:
            - open_upstream_http_connection is called once with
              (handler.config, "example.com", 8080, "/proxied.txt", timeout=30).
            - The connection's putrequest() is called once with the method and
              the URL returned by open_upstream_http_connection.
            - putheader() is called once per original header, and endheaders()
              is called with body None.
        """
        # Arrange
        handler = MagicMock(spec=HttpProxyHandler)
        handler.config = make_config(
            allowed_hosts=None, http_upstream_ports=frozenset({8080})
        )
        handler.request_id = "reqid"
        handler.client_address = ("1.2.3.4", 5678)
        handler.path = "/proxied.txt"
        handler.headers = HTTPMessage()
        handler.headers["Host"] = "example.com:8080"
        handler.wfile = MagicMock()

        fake_conn = MagicMock()
        fake_conn.getresponse.return_value = MagicMock(
            status=200,
            getheaders=MagicMock(return_value=[("Content-Length", "5")]),
            read1=MagicMock(side_effect=[b"hello", b""]),
            length=0,  # whole declared body received
        )
        mock_open = MagicMock(
            return_value=(fake_conn, "http://example.com:8080/proxied.txt")
        )

        # Act
        with patch.object(static_module, "proxy_config") as mock_proxy_config:
            mock_proxy_config.open_upstream_http_connection = mock_open
            HttpProxyHandler._proxy_request(handler, "GET")

        # Assert
        mock_open.assert_called_once_with(
            handler.config, "example.com", 8080, "/proxied.txt", timeout=30
        )
        fake_conn.putrequest.assert_called_once_with(
            "GET",
            "http://example.com:8080/proxied.txt",
            skip_host=True,
            skip_accept_encoding=True,
        )
        fake_conn.putheader.assert_called_once_with("Host", "example.com:8080")
        fake_conn.endheaders.assert_called_once_with(None)


# ─────────────────────────────────────────────
# Integration: static file server
# ─────────────────────────────────────────────


class TestStaticFileServing:
    @pytest.mark.parametrize("method", ["GET", "HEAD"])
    @pytest.mark.parametrize(
        ("static_domain", "host_header"),
        [
            ("files.local", "FILES.local"),
            ("Files.Local", "files.local:80"),
            ("FILES.LOCAL", "Files.Local"),
        ],
    )
    def test_static_domain_match_is_case_insensitive(
        self, static_server, method, static_domain, host_header
    ):
        """The Host header matches STATIC_DOMAIN regardless of letter case.

        Pre-conditions:
            - The static server is running with a mixed-case static_domain.
            - hello.txt containing "hello world" exists in its root.
        Steps:
            1. Send GET/HEAD /hello.txt with a Host header differing in case
               from the configured static_domain (optionally with a port).
        Expected results:
            - The file is served locally (200) rather than proxied upstream.
            - For GET the body is "hello world".
        """
        # Arrange
        static_server.configure(static_domain=static_domain)
        (static_server.root / "hello.txt").write_text("hello world")

        # Act
        r = requests.request(
            method,
            f"{static_server.base_url}/hello.txt",
            headers={"Host": host_header},
        )

        # Assert
        assert r.status_code == 200
        if method == "GET":
            assert r.text == "hello world"

    def test_existing_file_returns_200(self, static_server):
        """An existing file is served with its contents.

        Pre-conditions:
            - The static server is running.
            - hello.txt containing "hello world" exists in its root.
        Steps:
            1. GET /hello.txt.
        Expected results:
            - Status is 200 and the body is "hello world".
        """
        # Arrange
        (static_server.root / "hello.txt").write_text("hello world")

        # Act
        r = requests.get(f"{static_server.base_url}/hello.txt")

        # Assert
        assert r.status_code == 200
        assert r.text == "hello world"

    def test_missing_file_returns_404(self, static_server):
        """A request for a file that does not exist returns 404.

        Pre-conditions:
            - The static server is running.
            - nonexistent.txt does not exist in its root.
        Steps:
            1. GET /nonexistent.txt.
        Expected results:
            - Status is 404.
        """
        # Arrange: nothing to create; the file must be absent.

        # Act
        r = requests.get(f"{static_server.base_url}/nonexistent.txt")

        # Assert
        assert r.status_code == 404

    def test_directory_listing_returns_200(self, static_server):
        """Requesting the root path returns successfully.

        Pre-conditions:
            - The static server is running.
            - index.html exists in its root.
        Steps:
            1. GET / (following any redirect; SimpleHTTPRequestHandler may
               redirect a bare "/").
        Expected results:
            - Final status is 200.
        """
        # Arrange
        (static_server.root / "index.html").write_text("<h1>Hi</h1>")

        # Act
        r = requests.get(f"{static_server.base_url}/")

        # Assert
        assert r.status_code == 200

    def test_directory_listing_contains_filename(self, static_server):
        """The directory listing names the files in the directory.

        Pre-conditions:
            - The static server is running.
            - somefile.txt exists in its root and there is no index.html.
        Steps:
            1. GET /.
        Expected results:
            - The response body contains "somefile.txt".
        """
        # Arrange
        (static_server.root / "somefile.txt").write_text("data")

        # Act
        r = requests.get(f"{static_server.base_url}/")

        # Assert
        assert "somefile.txt" in r.text

    def test_nested_file(self, static_server):
        """A file in a subdirectory is served.

        Pre-conditions:
            - The static server is running.
            - sub/data.json containing {"key": "value"} exists in its root.
        Steps:
            1. GET /sub/data.json.
        Expected results:
            - Status is 200 and the body parses as {"key": "value"}.
        """
        # Arrange
        subdir = static_server.root / "sub"
        subdir.mkdir()
        (subdir / "data.json").write_text('{"key": "value"}')

        # Act
        r = requests.get(f"{static_server.base_url}/sub/data.json")

        # Assert
        assert r.status_code == 200
        assert r.json() == {"key": "value"}

    def test_missing_nested_path_returns_404(self, static_server):
        """A missing file under a nonexistent subdirectory returns 404.

        Pre-conditions:
            - The static server is running.
            - Neither sub/ nor sub/missing.txt exists.
        Steps:
            1. GET /sub/missing.txt.
        Expected results:
            - Status is 404.
        """
        # Arrange: nothing to create; the path must be absent.

        # Act
        r = requests.get(f"{static_server.base_url}/sub/missing.txt")

        # Assert
        assert r.status_code == 404

    def test_head_request(self, static_server):
        """HEAD returns headers (including Content-Length) and no body.

        Pre-conditions:
            - The static server is running.
            - page.html exists in its root.
        Steps:
            1. HEAD /page.html.
        Expected results:
            - Status is 200.
            - A Content-Length header is present.
            - The body is empty.
        """
        # Arrange
        (static_server.root / "page.html").write_text("<html></html>")

        # Act
        r = requests.head(f"{static_server.base_url}/page.html")

        # Assert
        assert r.status_code == 200
        assert r.headers.get("Content-Length") is not None
        assert r.content == b""

    def test_large_file(self, static_server):
        """A 1 MiB file is served in full.

        Pre-conditions:
            - The static server is running.
            - bigfile.bin of 1,048,576 bytes exists in its root.
        Steps:
            1. GET /bigfile.bin.
        Expected results:
            - Status is 200 and the body is exactly 1,048,576 bytes.
        """
        # Arrange
        data = b"x" * 1_048_576
        (static_server.root / "bigfile.bin").write_bytes(data)

        # Act
        r = requests.get(f"{static_server.base_url}/bigfile.bin")

        # Assert
        assert r.status_code == 200
        assert len(r.content) == 1_048_576

    def test_empty_file_returns_200(self, static_server):
        """A zero-byte file is served with an empty body.

        Pre-conditions:
            - The static server is running.
            - empty.txt with no content exists in its root.
        Steps:
            1. GET /empty.txt.
        Expected results:
            - Status is 200 and the body is empty.
        """
        # Arrange
        (static_server.root / "empty.txt").write_bytes(b"")

        # Act
        r = requests.get(f"{static_server.base_url}/empty.txt")

        # Assert
        assert r.status_code == 200
        assert r.content == b""

    def test_path_traversal_blocked(self, static_server):
        """A "../" path cannot escape the served root.

        Pre-conditions:
            - The static server is running.
        Steps:
            1. GET /../etc/passwd.
        Expected results:
            - Status is not 200, so no file outside the root is served.
        """
        # Arrange: nothing to create.

        # Act
        r = requests.get(f"{static_server.base_url}/../etc/passwd")

        # Assert
        assert r.status_code != 200

    def test_concurrent_requests(self, static_server):
        """Simultaneous requests each receive their own file's content.

        Pre-conditions:
            - The static server is running.
            - a.txt ("aaa") and b.txt ("bbb") exist in its root.
        Steps:
            1. GET /a.txt and /b.txt concurrently from two threads.
        Expected results:
            - Both responses are 200.
            - The set of bodies is {"aaa", "bbb"}.
        """
        # Arrange
        (static_server.root / "a.txt").write_text("aaa")
        (static_server.root / "b.txt").write_text("bbb")
        urls = [
            f"{static_server.base_url}/a.txt",
            f"{static_server.base_url}/b.txt",
        ]

        # Act
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(requests.get, urls))

        # Assert
        assert all(r.status_code == 200 for r in responses)
        bodies = {r.text for r in responses}
        assert bodies == {"aaa", "bbb"}


# ─────────────────────────────────────────────
# Domain filtering
# ─────────────────────────────────────────────


class TestDomainFiltering:
    def test_no_domain_configured_proxies_all(self, static_server, monkeypatch):
        """With no STATIC_DOMAIN, every request is proxied, never served locally.

        Pre-conditions:
            - The static server is running.
            - STATIC_DOMAIN is "".
            - The Host header names an unresolvable host (unreachable.invalid).
        Steps:
            1. GET /hi.txt with Host "unreachable.invalid".
        Expected results:
            - Status is 502: the request was proxied and the upstream failed.
        """
        # Arrange
        static_server.configure(static_domain="")

        # Act
        r = requests.get(
            f"{static_server.base_url}/hi.txt",
            headers={"Host": "unreachable.invalid"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 502

    def test_matching_host_serves_file(self, static_server, monkeypatch):
        """A Host equal to STATIC_DOMAIN is served from the static root.

        Pre-conditions:
            - The static server is running.
            - STATIC_DOMAIN is "files.example.com".
            - index.html exists in its root.
        Steps:
            1. GET /index.html with Host "files.example.com".
        Expected results:
            - Status is 200.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (static_server.root / "index.html").write_text("<h1>ok</h1>")

        # Act
        r = requests.get(
            f"{static_server.base_url}/index.html",
            headers={"Host": "files.example.com"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200

    def test_matching_host_with_port_serves_file(self, static_server, monkeypatch):
        """A port suffix on the Host header does not defeat the domain match.

        Pre-conditions:
            - The static server is running.
            - STATIC_DOMAIN is "files.example.com".
            - doc.txt exists in its root.
        Steps:
            1. GET /doc.txt with Host "files.example.com:9000".
        Expected results:
            - Status is 200.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (static_server.root / "doc.txt").write_text("data")

        # Act
        r = requests.get(
            f"{static_server.base_url}/doc.txt",
            headers={"Host": "files.example.com:9000"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200


# ─────────────────────────────────────────────
# HTTP proxy behavior
# ─────────────────────────────────────────────


class TestProxyBehavior:
    def test_wrong_host_proxies_get(self, static_server, upstream_server, monkeypatch):
        """A GET for a non-static Host is proxied to that host.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - An upstream server is running and holds proxied.txt
              ("from upstream").
        Steps:
            1. GET /proxied.txt with the Host header set to the upstream.
        Expected results:
            - Status is 200 and the body is "from upstream".
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (upstream_server.root / "proxied.txt").write_text("from upstream")

        # Act
        r = requests.get(
            f"{static_server.base_url}/proxied.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200
        assert r.text == "from upstream"

    def test_wrong_host_proxies_head(self, static_server, upstream_server, monkeypatch):
        """A HEAD for a non-static Host is proxied and returns no body.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - An upstream server is running and holds headtest.html.
        Steps:
            1. HEAD /headtest.html with the Host header set to the upstream.
        Expected results:
            - Status is 200 and the body is empty.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (upstream_server.root / "headtest.html").write_text("<html></html>")

        # Act
        r = requests.head(
            f"{static_server.base_url}/headtest.html",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200
        assert r.content == b""

    def test_proxy_preserves_path(self, static_server, upstream_server, monkeypatch):
        """The full request path is forwarded to the upstream.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - The upstream holds deep/path/file.txt ("deep content").
        Steps:
            1. GET /deep/path/file.txt with the Host header set to the upstream.
        Expected results:
            - Status is 200 and the body is "deep content".
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        subdir = upstream_server.root / "deep" / "path"
        subdir.mkdir(parents=True)
        (subdir / "file.txt").write_text("deep content")

        # Act
        r = requests.get(
            f"{static_server.base_url}/deep/path/file.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200
        assert r.text == "deep content"

    def test_proxy_404_from_upstream_forwarded(
        self, static_server, upstream_server, monkeypatch
    ):
        """An upstream 404 is passed through to the client unchanged.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - The upstream is running and does not have nonexistent.txt.
        Steps:
            1. GET /nonexistent.txt with the Host header set to the upstream.
        Expected results:
            - Status is 404.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        r = requests.get(
            f"{static_server.base_url}/nonexistent.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 404

    def test_unreachable_upstream_returns_502(self, static_server, monkeypatch):
        """A connection failure to the upstream yields 502 Bad Gateway.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - Nothing is listening on 127.0.0.1:1.
        Steps:
            1. GET /anything.txt with Host "127.0.0.1:1".
        Expected results:
            - Status is 502.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        r = requests.get(
            f"{static_server.base_url}/anything.txt",
            headers={"Host": "127.0.0.1:1"},  # port 1 is never open
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 502

    def test_invalid_port_in_host_header_returns_400(self, static_server, monkeypatch):
        """An out-of-range port in the Host header is rejected with 400.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
        Steps:
            1. GET /anything.txt with Host "example.com:99999".
        Expected results:
            - Status is 400.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        r = requests.get(
            f"{static_server.base_url}/anything.txt",
            headers={"Host": "example.com:99999"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 400

    @pytest.mark.parametrize(
        "host", ["evil.com\x1b[31m", "evil com", "", "exa_mple..com", "example.com:8o"]
    )
    def test_invalid_host_header_returns_400(self, static_server, monkeypatch, host):
        """Malformed Host headers are rejected with 400.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - The parametrized host is one of: containing an ANSI escape,
              containing a space, empty, containing "_" and "..", or with a
              non-numeric port.
        Steps:
            1. GET /anything.txt with the parametrized Host header.
        Expected results:
            - Status is 400.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        r = requests.get(
            f"{static_server.base_url}/anything.txt",
            headers={"Host": host},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 400

    @pytest.mark.parametrize("host", ["[fd00::5]:8080", "[::1]:8080", "[::1]", "::1"])
    def test_ipv6_literal_host_returns_400_with_reason(
        self, static_server, caplog, host
    ):
        """IPv6 literal Host values are rejected with 400 and an explicit log reason.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - The parametrized host is an IPv6 literal, bracketed (with or
              without a port) or bare.
        Steps:
            1. GET /anything.txt with the parametrized Host header.
        Expected results:
            - Status is 400 (not 502 from a failed connect to a mangled name).
            - The warning log names the IPv6 literal as the reason.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        with caplog.at_level(logging.WARNING):
            r = requests.get(
                f"{static_server.base_url}/anything.txt",
                headers={"Host": host},
                allow_redirects=False,
            )

        # Assert
        assert r.status_code == 400
        assert "Invalid IPv6 literal (not supported) in Host header" in caplog.text

    @pytest.mark.parametrize("method", ["GET", "HEAD"])
    @pytest.mark.parametrize(
        "host", ["files.example.com:junk", "files.example.com:99999"]
    )
    def test_malformed_static_domain_host_returns_400(
        self, static_server, method, host
    ):
        """A malformed Host naming STATIC_DOMAIN is rejected, not served statically.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - doc.txt exists in the static root.
            - The parametrized host is the static domain with a bad port.
        Steps:
            1. Send the parametrized method for /doc.txt with that Host header.
        Expected results:
            - Status is 400.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (static_server.root / "doc.txt").write_text("data")

        # Act
        r = requests.request(
            method,
            f"{static_server.base_url}/doc.txt",
            headers={"Host": host},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 400

    @pytest.mark.parametrize("method", [b"GET", b"HEAD"])
    def test_duplicate_host_naming_static_domain_returns_400(
        self, static_server, method
    ):
        """Two Host headers, the first naming STATIC_DOMAIN, are rejected with 400.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - doc.txt exists in the static root.
        Steps:
            1. Send the parametrized method for /doc.txt with
               "Host: files.example.com" then "Host: evil.com".
        Expected results:
            - The client receives a 400 status line.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        (static_server.root / "doc.txt").write_text("data")
        request = (
            method + b" /doc.txt HTTP/1.1\r\nHost: files.example.com\r\n"
            b"Host: evil.com\r\nConnection: close\r\n\r\n"
        )

        # Act
        response = _raw_http(static_server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]


# ─────────────────────────────────────────────
# HTTP verb proxying
# ─────────────────────────────────────────────


class TestHttpVerbProxying:
    @pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def test_verb_is_proxied(
        self, static_server, method_upstream_server, monkeypatch, method
    ):
        """Non-GET/HEAD verbs are forwarded to the upstream.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - method_upstream_server answers any method M with 200 "M OK".
        Steps:
            1. Send the parametrized method to /anything with the Host header
               set to the upstream.
        Expected results:
            - Status is 200 and the body is "<method> OK".
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")

        # Act
        r = requests.request(
            method,
            f"{static_server.base_url}/anything",
            headers={"Host": f"127.0.0.1:{method_upstream_server.port}"},
        )

        # Assert
        assert r.status_code == 200
        assert r.text == f"{method} OK"


# ─────────────────────────────────────────────
# ALLOWED_HOSTS filtering
# ─────────────────────────────────────────────


class TestAllowedHosts:
    def test_allowed_domain_is_proxied(
        self, static_server, upstream_server, monkeypatch
    ):
        """A Host matching ALLOWED_HOSTS is proxied.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - ALLOWED_HOSTS is [r"127\\.0\\.0\\.1"].
            - The upstream holds hi.txt.
        Steps:
            1. GET /hi.txt with the Host header set to the upstream.
        Expected results:
            - Status is 200.
        """
        # Arrange
        static_server.configure(
            static_domain="files.example.com",
            allowed_hosts=[re.compile(r"127\.0\.0\.1")],
        )
        (upstream_server.root / "hi.txt").write_text("allowed")

        # Act
        r = requests.get(
            f"{static_server.base_url}/hi.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200

    def test_disallowed_domain_returns_403(self, static_server, monkeypatch):
        """A Host not matching ALLOWED_HOSTS is refused with 403.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - ALLOWED_HOSTS is [r"allowed\\.com"].
        Steps:
            1. GET /anything with Host "evil.com".
        Expected results:
            - Status is 403.
        """
        # Arrange
        static_server.configure(
            static_domain="files.example.com",
            allowed_hosts=[re.compile(r"allowed\.com")],
        )

        # Act
        r = requests.get(
            f"{static_server.base_url}/anything",
            headers={"Host": "evil.com"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 403

    def test_no_allowed_hosts_configured_proxies_all(
        self, static_server, upstream_server, monkeypatch
    ):
        """With ALLOWED_HOSTS unset, no host filtering is applied.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - ALLOWED_HOSTS is None.
            - The upstream holds open.txt.
        Steps:
            1. GET /open.txt with the Host header set to the upstream.
        Expected results:
            - Status is 200.
        """
        # Arrange
        static_server.configure(
            static_domain="files.example.com",
            allowed_hosts=None,
        )
        (upstream_server.root / "open.txt").write_text("open")

        # Act
        r = requests.get(
            f"{static_server.base_url}/open.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200

    def test_wildcard_allowed_domain(self, static_server, upstream_server, monkeypatch):
        """A wildcard pattern converted by wildcard_to_regex permits matching hosts.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - ALLOWED_HOSTS is the regex for the wildcard "127.0.0.*".
            - The upstream holds wc.txt.
        Steps:
            1. GET /wc.txt with the Host header set to the upstream
               (127.0.0.1:<port>).
        Expected results:
            - Status is 200.
        """
        # Arrange
        from wonderwall.support.host_patterns import (
            wildcard_to_regex as _wildcard_to_regex,
        )

        static_server.configure(
            static_domain="files.example.com",
            allowed_hosts=[_wildcard_to_regex("127.0.0.*")],
        )
        (upstream_server.root / "wc.txt").write_text("wildcard")

        # Act
        r = requests.get(
            f"{static_server.base_url}/wc.txt",
            headers={"Host": f"127.0.0.1:{upstream_server.port}"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200


# ─────────────────────────────────────────────
# Request-target validation (ALLOWED_HOSTS bypass)
#
# Background: when a forward proxy is configured, the handler checks the Host
# header against ALLOWED_HOSTS and then builds an absolute URI for the upstream
# proxy by string-concatenating "http://<Host><request target>". The request
# target was never validated, so a target that does not start with "/" changes
# the authority the upstream proxy sees, e.g. with "Host: allowed.com":
#
#   GET @evil.com/x   ->  http://allowed.com@evil.com/x   (allowed.com is userinfo; host is evil.com)
#   GET .evil.com/x   ->  http://allowed.com.evil.com/x   (host is allowed.com.evil.com)
#   GET ?@evil.com/x  ->  http://allowed.com?@evil.com/x  (authority/query confusion)
#
# That lets the sandboxed workload reach hosts that ALLOWED_HOSTS forbids.
#
# The tests below pin the required behaviour: only origin-form targets (those
# starting with "/") may be forwarded; anything else is answered with a 400 by
# the handler and never reaches the upstream proxy. Each test observes the
# upstream side through a stub proxy that records the request line it receives
# (conftest.recording_proxy), so "not forwarded" means the stub saw nothing.
# ─────────────────────────────────────────────


def _raw_request(base_url: str, method: str, target: str, host: str) -> bytes:
    """Send one HTTP/1.1 request over a raw socket and return the full response bytes.

    The request target is written to the wire verbatim. This is needed because
    requests/urllib3 normalise or reject targets such as "@evil.com/x", so they
    cannot be used to reproduce the attack. "Connection: close" makes the server
    end the response by closing the socket, which is what terminates the read loop.
    """
    port = int(base_url.rsplit(":", 1)[1])
    data = f"{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(data)
        received = b""
        while chunk := s.recv(4096):
            received += chunk
    return received


@pytest.fixture()
def forward_proxied_server(static_server, recording_proxy, monkeypatch):
    """The HTTP proxy configured as in the default deployment, with a recording upstream.

    - ALLOWED_HOSTS permits only "allowed.com", so any request that reaches the
      stub for another authority is an allow-list bypass.
    - STATIC_DOMAIN is moved off the server's own address so requests are
      proxied rather than served as static files.
    - PROXY_URL points at the recording stub, with NO_PROXY empty and AUTO_PROXY
      off, so every proxied request is sent to the stub as an absolute URI.

    Returns (static_server, recording_proxy): send requests to
    static_server.base_url and inspect recording_proxy.received.
    """
    static_server.configure(
        static_domain="files.example.com",
        allowed_hosts=[re.compile(r"allowed\.com")],
        proxy_url=recording_proxy.url,
        no_proxy=[],
        auto_proxy=False,
    )
    return static_server, recording_proxy


class TestUpstreamPorts:
    """HTTP_UPSTREAM_PORTS limits which Host-header ports are proxied."""

    @pytest.fixture()
    def direct(self, static_server, upstream_server, monkeypatch):
        """No forward proxy; only the default port 80 is permitted."""
        static_server.configure(
            static_domain="files.example.com",
            http_upstream_ports=frozenset({80}),
            allowed_hosts=[re.compile(r"127\.0\.0\.1")],
            proxy_url=None,
        )
        return static_server, upstream_server

    def test_disallowed_port_returns_403_without_forward_proxy(self, direct, caplog):
        """An allowed host on a port outside HTTP_UPSTREAM_PORTS is refused.

        Pre-conditions:
            - ALLOWED_HOSTS permits 127.0.0.1 and HTTP_UPSTREAM_PORTS is {80}.
            - No forward proxy is configured.
            - An upstream server on another port holds f.txt ("secret").
        Steps:
            1. GET /f.txt with the Host header naming the upstream's port.
        Expected results:
            - Status is 403 and the body does not contain "secret".
            - A warning "Upstream port not allowed" is logged.
        """
        # Arrange
        server, upstream = direct
        (upstream.root / "f.txt").write_text("secret")

        # Act
        with caplog.at_level(logging.WARNING):
            response = _raw_request(
                server.base_url, "GET", "/f.txt", f"127.0.0.1:{upstream.port}"
            )

        # Assert
        assert response.startswith(b"HTTP/1.1 403")
        assert b"secret" not in response
        assert "Upstream port not allowed" in caplog.text

    def test_allowed_port_is_proxied_without_forward_proxy(self, direct, monkeypatch):
        """A port listed in HTTP_UPSTREAM_PORTS is proxied.

        Pre-conditions:
            - ALLOWED_HOSTS permits 127.0.0.1; no forward proxy is configured.
            - HTTP_UPSTREAM_PORTS includes the upstream server's port.
            - The upstream holds f.txt ("hello").
        Steps:
            1. GET /f.txt with the Host header naming the upstream's port.
        Expected results:
            - Status is 200 and the body is "hello".
        """
        # Arrange
        server, upstream = direct
        (upstream.root / "f.txt").write_text("hello")
        server.configure(http_upstream_ports=frozenset({80, upstream.port}))

        # Act
        response = _raw_request(
            server.base_url, "GET", "/f.txt", f"127.0.0.1:{upstream.port}"
        )

        # Assert
        assert response.startswith(b"HTTP/1.1 200")
        assert response.endswith(b"hello")

    def test_disallowed_port_returns_403_with_forward_proxy(
        self, forward_proxied_server, monkeypatch
    ):
        """An allowed host on a disallowed port never reaches the forward proxy.

        Pre-conditions:
            - ALLOWED_HOSTS permits allowed.com and HTTP_UPSTREAM_PORTS is {80}.
            - A recording forward proxy is configured.
        Steps:
            1. GET /x with Host "allowed.com:8080".
        Expected results:
            - Status is 403.
            - The forward proxy received no requests.
        """
        # Arrange
        server, stub = forward_proxied_server
        server.configure(http_upstream_ports=frozenset({80}))

        # Act
        response = _raw_request(server.base_url, "GET", "/x", "allowed.com:8080")

        # Assert
        assert response.startswith(b"HTTP/1.1 403")
        assert stub.received == []

    def test_allowed_port_goes_through_forward_proxy(
        self, forward_proxied_server, monkeypatch
    ):
        """A permitted non-default port is forwarded to the forward proxy.

        Pre-conditions:
            - ALLOWED_HOSTS permits allowed.com and HTTP_UPSTREAM_PORTS is {80, 8080}.
            - A recording forward proxy is configured.
        Steps:
            1. GET /x with Host "allowed.com:8080".
        Expected results:
            - Status is 200.
            - The forward proxy received "GET http://allowed.com:8080/x HTTP/1.1".
        """
        # Arrange
        server, stub = forward_proxied_server
        server.configure(http_upstream_ports=frozenset({80, 8080}))

        # Act
        response = _raw_request(server.base_url, "GET", "/x", "allowed.com:8080")

        # Assert
        assert response.startswith(b"HTTP/1.1 200")
        assert stub.received == ["GET http://allowed.com:8080/x HTTP/1.1"]

    def test_missing_port_defaults_to_80(self, forward_proxied_server, monkeypatch):
        """A Host without a port is treated as port 80, which is permitted by default.

        Pre-conditions:
            - ALLOWED_HOSTS permits allowed.com and HTTP_UPSTREAM_PORTS is {80}.
            - A recording forward proxy is configured.
        Steps:
            1. GET /x with Host "allowed.com".
        Expected results:
            - Status is 200.
            - The forward proxy received "GET http://allowed.com/x HTTP/1.1".
        """
        # Arrange
        server, stub = forward_proxied_server
        server.configure(http_upstream_ports=frozenset({80}))

        # Act
        response = _raw_request(server.base_url, "GET", "/x", "allowed.com")

        # Assert
        assert response.startswith(b"HTTP/1.1 200")
        assert stub.received == ["GET http://allowed.com/x HTTP/1.1"]

    @pytest.mark.parametrize("port", ["8o", "99999", "0", ""])
    def test_invalid_port_is_400_not_403(self, forward_proxied_server, port):
        """Invalid ports are rejected as malformed before the port allowlist applies.

        Pre-conditions:
            - ALLOWED_HOSTS permits allowed.com; a recording forward proxy is configured.
            - The Host port is non-numeric, out of range, zero or empty.
        Steps:
            1. GET /x with Host "allowed.com:<port>".
        Expected results:
            - Status is 400 (not 403, and not a silent default to 80).
            - The forward proxy received no requests.
        """
        # Arrange
        server, stub = forward_proxied_server

        # Act
        response = _raw_request(server.base_url, "GET", "/x", f"allowed.com:{port}")

        # Assert
        assert response.startswith(b"HTTP/1.1 400")
        assert stub.received == []


class TestRequestTargetValidation:
    """The handler must only forward origin-form request targets (starting with "/").

    Each test sends a raw request with "Host: allowed.com" (an allowed host) and
    checks both what the client gets back and what the upstream stub received.
    """

    @pytest.mark.parametrize(
        "target",
        ["@evil.com/x", ".evil.com/x", "?@evil.com/x", "http://evil.com/x", "*"],
    )
    def test_non_origin_form_target_returns_400_and_is_not_forwarded(
        self, forward_proxied_server, target
    ):
        """Targets not starting with "/" are rejected with 400 before any upstream URI is built.

        The first three targets are the exploit forms from the issue (userinfo,
        subdomain-suffix and query confusion). "http://evil.com/x" (absolute-form)
        and "*" (asterisk-form) are also not origin-form and would be concatenated
        into a nonsensical authority, so they must be rejected too.

        Pre-conditions:
            - forward_proxied_server is configured (ALLOWED_HOSTS permits only
              allowed.com; upstream is the recording stub).
        Steps:
            1. Send a raw "GET <target>" with Host "allowed.com".
        Expected results:
            - The client receives a 400 status line.
            - The stub proxy received no request at all.
        """
        # Arrange
        server, stub = forward_proxied_server

        # Act
        response = _raw_request(server.base_url, "GET", target, "allowed.com")

        # Assert
        assert response.startswith((b"HTTP/1.0 400", b"HTTP/1.1 400"))
        assert stub.received == []

    def test_non_origin_form_target_head_returns_400_without_body(
        self, forward_proxied_server
    ):
        """A rejected HEAD request gets a 400 status line and an empty body.

        HEAD responses must not carry a body (RFC 9110), and the handler's other
        error paths skip the body for HEAD. Also checks the stub saw nothing, so
        the rejection applies to every HTTP method, not just GET.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. Send a raw "HEAD @evil.com/x" with Host "allowed.com".
        Expected results:
            - The status line contains 400.
            - The body is empty.
            - The stub proxy received no request.
        """
        # Arrange
        server, stub = forward_proxied_server

        # Act
        response = _raw_request(server.base_url, "HEAD", "@evil.com/x", "allowed.com")

        # Assert
        head, _, body = response.partition(b"\r\n\r\n")
        assert b" 400 " in head.split(b"\r\n")[0]
        assert body == b""
        assert stub.received == []

    def test_origin_form_target_is_forwarded_with_allowed_authority(
        self, forward_proxied_server
    ):
        """Regression guard: a normal "GET /x" still works after the fix.

        Guards against a fix that rejects too much.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. Send a raw "GET /x" with Host "allowed.com".
        Expected results:
            - The client gets the stub's 200.
            - The stub received exactly "GET http://allowed.com/x HTTP/1.1",
              i.e. the authority is the validated Host header.
        """
        # Arrange
        server, stub = forward_proxied_server

        # Act
        response = _raw_request(server.base_url, "GET", "/x", "allowed.com")

        # Assert
        assert b" 200 " in response.split(b"\r\n")[0]
        assert stub.received == ["GET http://allowed.com/x HTTP/1.1"]

    def test_double_slash_target_keeps_allowed_authority(self, forward_proxied_server):
        """Regression guard: "GET //evil.com/x" cannot change the authority.

        A leading "//" looks like a network-path reference, so it is worth
        pinning that it cannot be turned into an authority. It starts with "/",
        so it is not rejected; Python's http.server also collapses a leading
        "//" in the request target to "/". This passes today and must keep
        passing. If the server stops collapsing "//", the expected line changes
        and this test flags it for review.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. Send a raw "GET //evil.com/x" with Host "allowed.com".
        Expected results:
            - The stub received exactly
              "GET http://allowed.com/evil.com/x HTTP/1.1"; the authority
              stays allowed.com.
        """
        # Arrange
        server, stub = forward_proxied_server

        # Act
        _raw_request(server.base_url, "GET", "//evil.com/x", "allowed.com")

        # Assert
        assert stub.received == ["GET http://allowed.com/evil.com/x HTTP/1.1"]


def _raw_http(base_url: str, request: bytes) -> bytes:
    """Send arbitrary raw bytes to the proxy and return everything it sends back.

    Used to craft requests that requests/urllib3 refuse to build, such as repeated
    headers or conflicting Content-Length values. The request must end the
    connection (Connection: close) so the read loop terminates.
    """
    port = int(base_url.rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.sendall(request)
        received = b""
        while chunk := s.recv(4096):
            received += chunk
    return received


class TestContentLengthValidation:
    """Ambiguous or malformed Content-Length is rejected before the body is read."""

    def test_duplicate_content_length_smuggling_returns_400_and_is_not_forwarded(
        self, forward_proxied_server
    ):
        """The request-smuggling payload from the issue is rejected.

        Pre-conditions:
            - forward_proxied_server is configured (ALLOWED_HOSTS permits only
              allowed.com; upstream is the recording stub).
        Steps:
            1. POST with Content-Length 61 then 4 and a 61-byte body containing
               a smuggled request for evil.com.
        Expected results:
            - The client receives a 400 status line.
            - The stub proxy received nothing.
        """
        # Arrange
        server, stub = forward_proxied_server
        smuggled = b"GET http://evil.com/smuggled HTTP/1.1\r\nHost: evil.com\r\n\r\n"
        body = b"AAAA" + smuggled
        request = (
            b"POST /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            b"Content-Length: 4\r\nConnection: close\r\n\r\n" + body
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]
        assert stub.received == []

    def test_duplicate_identical_content_length_returns_400(
        self, forward_proxied_server
    ):
        """Even identical repeated Content-Length headers are rejected.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with two "Content-Length: 4" headers and a 4-byte body.
        Expected results:
            - The client receives a 400 status line.
            - The stub proxy received nothing.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Content-Length: 4\r\nContent-Length: 4\r\n"
            b"Connection: close\r\n\r\nabcd"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]
        assert stub.received == []

    @pytest.mark.parametrize("value", ["abc", "-1", "+5", "4, 61", "1_0", ""])
    def test_malformed_content_length_returns_400(self, forward_proxied_server, value):
        """Content-Length that is not a plain non-negative integer is rejected.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with the malformed Content-Length value.
        Expected results:
            - The client receives a 400 status line (not a dropped connection).
            - The stub proxy received nothing.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Content-Length: " + value.encode() + b"\r\n"
            b"Connection: close\r\n\r\nabcd"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]
        assert stub.received == []

    def test_valid_content_length_forwards_body_intact(self, forward_proxied_server):
        """Regression guard: a normal POST body is still forwarded unchanged.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with Content-Length 5 and body "hello".
        Expected results:
            - The client gets the stub's 200.
            - The stub received body b"hello".
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Content-Length: 5\r\nConnection: close\r\n\r\nhello"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 200 " in response.split(b"\r\n")[0]
        assert stub.received_bodies == [b"hello"]


class TestTransferEncodingRejection:
    """Requests with Transfer-Encoding are rejected and the connection is closed."""

    def test_chunked_request_returns_501_and_is_not_forwarded(
        self, forward_proxied_server
    ):
        """A chunked POST gets 501 with no upstream request and no second response.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with Transfer-Encoding: chunked and a valid chunked body.
        Expected results:
            - Exactly one response, a 501 status line, with Connection: close.
            - The stub proxy received nothing.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /submit HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n0\r\n\r\n"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 501 " in response.split(b"\r\n")[0]
        assert response.count(b"HTTP/1.") == 1
        assert b"connection: close" in response.lower()
        assert stub.received == []

    def test_request_smuggled_in_chunk_data_is_not_processed(
        self, forward_proxied_server
    ):
        """A request placed inside chunk data is never handled as a second request.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST chunked whose chunk data is a full GET for allowed.com/smuggled.
        Expected results:
            - A single 501 response and nothing reaches the stub.
        """
        # Arrange
        server, stub = forward_proxied_server
        inner = b"GET /smuggled HTTP/1.1\r\nHost: allowed.com\r\n\r\n"
        request = (
            b"POST /submit HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n"
            + format(len(inner), "x").encode()
            + b"\r\n"
            + inner
            + b"\r\n0\r\n\r\n"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert response.count(b"HTTP/1.") == 1
        assert stub.received == []

    def test_transfer_encoding_with_content_length_returns_400(
        self, forward_proxied_server
    ):
        """Both Transfer-Encoding and Content-Length is a smuggling signal: 400.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with Content-Length: 5, Transfer-Encoding: chunked and a body.
        Expected results:
            - A single 400 response; nothing reaches the stub.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /submit HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"0\r\n\r\n"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]
        assert response.count(b"HTTP/1.") == 1
        assert stub.received == []


class TestRepeatedHeaderForwarding:
    """Repeated request headers are forwarded as received, not collapsed or merged."""

    def test_repeated_headers_are_forwarded_separately(self, forward_proxied_server):
        """Each occurrence of a repeated header reaches the upstream, in order.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. GET with Cookie a=1, Cookie b=2, X-Trace one, X-Trace two.
        Expected results:
            - The stub received two Cookie headers: "a=1" then "b=2".
            - The stub received two X-Trace headers: "one" then "two".
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"GET /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Cookie: a=1\r\nCookie: b=2\r\n"
            b"X-Trace: one\r\nX-Trace: two\r\nConnection: close\r\n\r\n"
        )

        # Act
        _raw_http(server.base_url, request)

        # Assert
        headers = [(k.lower(), v) for k, v in stub.received_headers[0]]
        assert [v for k, v in headers if k == "cookie"] == ["a=1", "b=2"]
        assert [v for k, v in headers if k == "x-trace"] == ["one", "two"]

    def test_headers_named_in_connection_are_stripped(self, forward_proxied_server):
        """Headers listed in Connection are hop-by-hop and are not forwarded.

        RFC 9110 section 7.6.1: an intermediary removes every field named in
        Connection before forwarding. Unrelated headers must be kept.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. GET with "Connection: close", "Connection: X-Foo", X-Foo and X-Keep.
        Expected results:
            - The stub received X-Keep but neither X-Foo nor Connection.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"GET /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Connection: close\r\nConnection: X-Foo\r\nX-Foo: bar\r\nX-Keep: yes\r\n\r\n"
        )

        # Act
        _raw_http(server.base_url, request)

        # Assert
        names = {k.lower() for k, _ in stub.received_headers[0]}
        assert "x-keep" in names
        assert "x-foo" not in names
        assert "connection" not in names

    @pytest.mark.parametrize("named", ["Host", "Content-Length"])
    def test_connection_cannot_strip_host_or_content_length(
        self, forward_proxied_server, named
    ):
        """Naming Host or Content-Length in Connection does not remove them.

        Stripping either after validation would desynchronise framing or let the
        upstream see a different authority than the ALLOWED_HOSTS check did.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. POST with Connection naming the header, Content-Length 5, body "hello".
        Expected results:
            - The stub received the named header and the full body.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"POST /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Connection: close\r\nConnection: " + named.encode() + b"\r\n"
            b"Content-Length: 5\r\n\r\nhello"
        )

        # Act
        _raw_http(server.base_url, request)

        # Assert
        names = {k.lower() for k, _ in stub.received_headers[0]}
        assert named.lower() in names
        assert stub.received_bodies == [b"hello"]

    def test_strip_hop_by_hop_applies_connection_tokens_to_any_header_list(self):
        """The helper used for responses removes fixed and Connection-named headers.

        Pre-conditions:
            - A response-style header list with repeats and a Connection header.
        Steps:
            1. Call _strip_hop_by_hop with the list and its Connection values.
        Expected results:
            - Keep-Alive, Connection and the token-named X-Foo (any case) are gone.
            - Other headers keep their order and repeats.
        """
        # Arrange
        items = [
            ("Set-Cookie", "a=1"),
            ("Connection", "Keep-Alive, x-foo"),
            ("Keep-Alive", "timeout=5"),
            ("X-FOO", "bar"),
            ("Set-Cookie", "b=2"),
        ]

        # Act
        result = strip_hop_by_hop_headers(items, ["Keep-Alive, x-foo"])

        # Assert
        assert result == [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]

    def test_duplicate_host_header_returns_400_and_is_not_forwarded(
        self, forward_proxied_server
    ):
        """Two Host headers are rejected so the allow-list and upstream agree.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. GET with "Host: allowed.com" then "Host: evil.com".
        Expected results:
            - The client receives a 400 status line.
            - The stub proxy received nothing.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"GET /x HTTP/1.1\r\nHost: allowed.com\r\nHost: evil.com\r\n"
            b"Connection: close\r\n\r\n"
        )

        # Act
        response = _raw_http(server.base_url, request)

        # Assert
        assert b" 400 " in response.split(b"\r\n")[0]
        assert stub.received == []

    def test_hop_by_hop_headers_are_still_stripped(self, forward_proxied_server):
        """Regression guard: hop-by-hop headers are not forwarded.

        Pre-conditions:
            - forward_proxied_server is configured as above.
        Steps:
            1. GET with Keep-Alive and Upgrade headers.
        Expected results:
            - The stub received neither header.
        """
        # Arrange
        server, stub = forward_proxied_server
        request = (
            b"GET /x HTTP/1.1\r\nHost: allowed.com\r\n"
            b"Keep-Alive: timeout=5\r\nUpgrade: foo\r\n"
            b"Connection: close\r\n\r\n"
        )

        # Act
        _raw_http(server.base_url, request)

        # Assert
        names = {k.lower() for k, _ in stub.received_headers[0]}
        assert "keep-alive" not in names
        assert "upgrade" not in names


# ─────────────────────────────────────────────
# Integration: real Squid sidecar (CI only — see conftest.real_squid_proxy)
# ─────────────────────────────────────────────


class TestProxyThroughRealSquid:
    def test_proxies_real_http_traffic_through_squid_to_internet(
        self, real_squid_proxy, static_server, monkeypatch
    ):
        """Proxied traffic reaches the real internet via a Squid sidecar.

        Pre-conditions:
            - A real Squid proxy is available (CI only; see
              conftest.real_squid_proxy) and has internet access.
            - proxy_config.PROXY_URL points at Squid and NO_PROXY is empty.
        Steps:
            1. GET / with Host "example.com" (redirects not followed).
        Expected results:
            - Status is 200.
        """
        # Arrange
        static_server.configure(
            proxy_url=real_squid_proxy,
            no_proxy=[],
        )

        # Act
        r = requests.get(
            f"{static_server.base_url}/",
            headers={"Host": "example.com"},
            allow_redirects=False,
        )

        # Assert
        assert r.status_code == 200


# ─────────────────────────────────────────────
# Log injection via the Host header
# ─────────────────────────────────────────────


class TestHostHeaderLogInjection:
    def test_obs_folded_host_is_rejected_and_logged_on_one_line(
        self, static_server, monkeypatch, caplog
    ):
        """An obs-fold continuation line cannot forge extra log entries.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com".
            - ALLOWED_HOSTS is [r"allowed\\.com"].
            - INFO-level log capture is enabled.
        Steps:
            1. Send a raw request with "Host: evil.com" followed by an
               obs-folded line " [FORGED] egress-audit allowed.com OK".
        Expected results:
            - The response is 400 or 403.
            - At least one log record was emitted.
            - No log message contains "\\n" or "\\r".
        """
        # Arrange
        static_server.configure(
            static_domain="files.example.com",
            allowed_hosts=[re.compile(r"allowed\.com")],
        )
        port = int(static_server.base_url.rsplit(":", 1)[1])
        data = (
            b"GET /x HTTP/1.1\r\nHost: evil.com\r\n [FORGED] egress-audit allowed.com OK\r\n"
            b"Connection: close\r\n\r\n"
        )

        # Act
        with (
            caplog.at_level("INFO"),
            socket.create_connection(("127.0.0.1", port), timeout=3.0) as s,
        ):
            s.sendall(data)
            received = b""
            while chunk := s.recv(4096):
                received += chunk

        # Assert
        assert received.startswith((b"HTTP/1.1 400", b"HTTP/1.1 403"))
        assert caplog.records
        for record in caplog.records:
            assert "\n" not in record.getMessage() and "\r" not in record.getMessage()


# ─────────────────────────────────────────────
# Upstream failures while relaying the response
#
# The upstream is a one-shot raw socket server so it can send a deliberately
# truncated or malformed response and then reset or close the connection. The
# client side is a raw keep-alive socket: without the fix the proxy either
# appends a 502 response to the body or leaves the connection open waiting for
# the rest of Content-Length, so a read-until-EOF either sees "502" or times out.
# ─────────────────────────────────────────────

_TRUNCATED_RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789"


@pytest.fixture()
def raw_upstream():
    """Factory starting a one-shot upstream that sends canned bytes then resets or closes.

    Call ``raw_upstream(response, reset=...)``; it returns ``(port, release)``. The
    upstream accepts one connection, reads the request headers, sends ``response``,
    then aborts with a TCP RST (``reset=True``, SO_LINGER 0) or closes cleanly.

    With ``reset=True`` the upstream waits for ``release.set()`` before resetting.
    An RST makes the proxy's kernel discard data the proxy has not read yet, so
    the test releases the reset only after the relayed bytes reached the client.
    """
    threads = []

    def start(response: bytes, reset: bool) -> tuple[int, threading.Event]:
        release = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(5.0)

        def serve():
            with srv:
                conn, _ = srv.accept()
                with conn:
                    conn.settimeout(5.0)
                    received = b""
                    while b"\r\n\r\n" not in received:
                        chunk = conn.recv(4096)
                        if not chunk:
                            return
                        received += chunk
                    conn.sendall(response)
                    if reset:
                        release.wait(timeout=3.0)
                        conn.setsockopt(
                            socket.SOL_SOCKET,
                            socket.SO_LINGER,
                            struct.pack("ii", 1, 0),
                        )

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        threads.append(thread)
        return srv.getsockname()[1], release

    yield start

    for thread in threads:
        thread.join(timeout=2.0)


def _keepalive_request(
    base_url: str,
    host: str,
    timeout: float = 3.0,
    close: bool = False,
    on_receive=None,
) -> bytes:
    """Send a GET over a raw socket and read until the server closes it.

    The request is keep-alive unless ``close`` is set, so only the proxy deciding
    to close ends the read. ``on_receive(received)`` is called after each chunk.
    Fails the test if the server neither closes the connection nor stops sending
    within ``timeout`` seconds (guards against a client hang).
    """
    port = int(base_url.rsplit(":", 1)[1])
    connection = "Connection: close\r\n" if close else ""
    data = f"GET /file.bin HTTP/1.1\r\nHost: {host}\r\n{connection}\r\n".encode()
    received = b""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(data)
        try:
            while chunk := s.recv(4096):
                received += chunk
                if on_receive is not None:
                    on_receive(received)
        except TimeoutError:
            pytest.fail(f"proxy left the client connection open; got {received!r}")
        except ConnectionResetError:
            pass  # an abort by RST is also an acceptable way to end the connection
    return received


class TestUpstreamFailureMidResponse:
    @pytest.mark.parametrize("reset", [True, False], ids=["reset", "clean-close"])
    def test_upstream_failure_mid_body_aborts_client_connection(
        self, static_server, raw_upstream, reset
    ):
        """An upstream failure after the headers were relayed closes the client connection.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com", so requests are proxied.
            - A raw upstream replies 200 with Content-Length 100 but sends only
              10 body bytes, then resets (reset) or closes cleanly (clean-close).
              The reset is held back until the client has received those bytes.
        Steps:
            1. Send a keep-alive GET through the proxy for the raw upstream.
            2. Read until the proxy closes the connection, releasing the upstream
               reset once the 10 body bytes have arrived.
        Expected results:
            - The response starts with the upstream's 200 status line.
            - The body is exactly the 10 bytes the upstream sent.
            - No 502 response was written into the stream.
            - The proxy closed the connection instead of leaving it open.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        port, release = raw_upstream(_TRUNCATED_RESPONSE, reset=reset)

        def release_once_body_relayed(received):
            if received.endswith(b"0123456789"):
                release.set()

        # Act
        received = _keepalive_request(
            static_server.base_url,
            f"127.0.0.1:{port}",
            on_receive=release_once_body_relayed,
        )

        # Assert
        assert received.startswith(b"HTTP/1.1 200")
        head, _, body = received.partition(b"\r\n\r\n")
        assert b"content-length: 100" in head.lower()
        assert body == b"0123456789"
        assert b"502" not in received and b"Bad Gateway" not in received

    def test_upstream_bad_status_line_returns_502(self, static_server, raw_upstream):
        """A malformed upstream status line, before any headers were sent, yields 502.

        Pre-conditions:
            - STATIC_DOMAIN is "files.example.com", so requests are proxied.
            - A raw upstream replies with a line that is not an HTTP status line,
              then closes the connection.
        Steps:
            1. Send a GET with "Connection: close" through the proxy for the raw
               upstream (the 502 is a complete response, so the connection may
               otherwise stay open).
        Expected results:
            - The client receives a 502 Bad Gateway response.
        """
        # Arrange
        static_server.configure(static_domain="files.example.com")
        port, _ = raw_upstream(b"GARBAGE NOT HTTP\r\n\r\n", reset=False)

        # Act
        received = _keepalive_request(
            static_server.base_url, f"127.0.0.1:{port}", close=True
        )

        # Assert
        assert received.startswith(b"HTTP/1.1 502")
