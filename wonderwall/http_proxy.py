"""Static file HTTP server."""

import logging
import os
import socket
import time
import uuid
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from wonderwall import proxy_config
from wonderwall.config import env_int
from wonderwall.https_proxy import _parse_allowed_hosts
from wonderwall.support.hostname import is_valid_hostname
from wonderwall.transfer_stats import TransferStats

log = logging.getLogger(__name__)

HTTP_PORT = env_int("HTTP_PORT", 80, 1, 65535)
STATIC_DIR = os.getenv("STATIC_DIR", "./static")
STATIC_DOMAIN = os.getenv("STATIC_DOMAIN", socket.gethostname())
ALLOWED_HOSTS = _parse_allowed_hosts(
    os.getenv("ALLOWED_HOSTS")
)  # None = allow any host

# Hop-by-hop headers that a proxy always removes. This is the fixed list from RFC 2616
# section 13.5.1. RFC 7230 section 6.1 and RFC 9110 section 7.6.1 replaced the list with
# the "Connection" mechanism (see _strip_hop_by_hop) but still require proxies to remove
# connection-specific fields they know about. "Transfer-Encoding" is RFC 9112 section 6.1;
# "Upgrade" is RFC 9110 section 7.8.
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


# Headers that must survive even when named in "Connection". Removing them after the
# request was framed and validated would let a client desynchronise the upstream
# connection (Content-Length) or defeat the ALLOWED_HOSTS check (Host).
_NEVER_STRIPPED = frozenset({"content-length", "host"})


def _strip_hop_by_hop(items, connection_values) -> list[tuple[str, str]]:
    """Drop hop-by-hop headers from (name, value) pairs, preserving order and repeats.

    Removes the fixed _HOP_BY_HOP set plus every header named in a Connection header,
    as required of intermediaries by RFC 9110 section 7.6.1 (RFC 7230 section 6.1).
    """
    named = {
        token.strip().lower()
        for value in connection_values
        for token in value.split(",")
        if token.strip()
    } - _NEVER_STRIPPED
    return [(k, v) for k, v in items if k.lower() not in _HOP_BY_HOP | named]


def _build_forward_headers(headers) -> list[tuple[str, str]]:
    """Return the request headers to forward, as received.

    Hop-by-hop headers (see _strip_hop_by_hop) are dropped. Repeated fields (Cookie,
    X-Forwarded-For, ...) are kept as separate entries in their original order rather
    than collapsed or merged.
    """
    return _strip_hop_by_hop(headers.items(), headers.get_all("Connection", []))


class HttpProxyHandler(SimpleHTTPRequestHandler):
    """HTTP request handler that serves static files for STATIC_DOMAIN and proxies all other requests."""

    protocol_version = "HTTP/1.1"

    def __init__(self, *args, **kwargs):
        self.request_id = str(uuid.uuid4())[
            :8
        ]  # 8-character request ID for consistency
        super().__init__(*args, **kwargs)

    def log_message(self, format, *args):
        """Route access log output through the module logger with request ID."""
        log.info(
            "[%s] HTTP %s %s", self.request_id, self.address_string(), format % args
        )

    def _proxy_request(self, method: str) -> None:
        """Forward an HTTP request to the upstream host named in the Host header."""
        host_header = self.headers.get("Host", "")
        parts = host_header.split(":", 1)
        hostname = parts[0]
        port_valid = len(parts) == 1 or (parts[1].isascii() and parts[1].isdigit())
        port = int(parts[1]) if len(parts) == 2 and port_valid else 80
        host_error = None
        if len(self.headers.get_all("Host", [])) > 1:
            # The allow-list checks one Host value; forwarding another would bypass it.
            host_error = "duplicate Host"
        elif not is_valid_hostname(hostname):
            host_error = "hostname"
        elif not port_valid or not (1 <= port <= 65535):
            host_error = "port"
        if host_error:
            log.warning(
                "[%s] Invalid %s in Host header: %r",
                self.request_id,
                host_error,
                host_header,
            )
            body = b"400 Bad Request\n"
            self.send_response_only(400)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            return

        # Only origin-form targets are accepted. The upstream URI is built by concatenating
        # the Host header and this target, so anything not starting with "/" (e.g. "@evil.com/x")
        # could change the authority the upstream proxy connects to and bypass ALLOWED_HOSTS.
        if not self.path.startswith("/"):
            log.warning(
                "[%s] Rejected non-origin-form request target: %r",
                self.request_id,
                self.path,
            )
            body = b"400 Bad Request\n"
            self.send_response_only(400)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            return

        if ALLOWED_HOSTS is not None and not any(
            p.fullmatch(hostname) for p in ALLOWED_HOSTS
        ):
            log.warning("[%s] Proxy domain not allowed: %r", self.request_id, hostname)
            body = b"403 Forbidden\n"
            self.send_response_only(403)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)
            return

        # Request bodies with Transfer-Encoding (e.g. chunked) are not supported. The
        # body would be neither read nor forwarded, and the unread bytes would be parsed
        # as the next request on this connection (smuggling). Reject and close instead.
        # Mixed with Content-Length it is a smuggling signal (RFC 9112 sections 6.1, 6.3).
        if "Transfer-Encoding" in self.headers:
            has_length = "Content-Length" in self.headers
            status, text = (
                (400, b"400 Bad Request\n")
                if has_length
                else (
                    501,
                    b"501 Not Implemented\n",
                )
            )
            log.warning(
                "[%s] Rejected request with Transfer-Encoding %r%s",
                self.request_id,
                self.headers.get_all("Transfer-Encoding"),
                " and Content-Length" if has_length else "",
            )
            self.send_response_only(status)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(text)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            if method != "HEAD":
                self.wfile.write(text)
            return

        # Reject ambiguous or malformed Content-Length before reading the body (RFC 7230
        # section 3.3.3). Forwarding a length that differs from the one used to read the
        # body would let trailing bytes be parsed as a second request by the upstream.
        content_length_values = self.headers.get_all("Content-Length", [])
        if len(content_length_values) > 1 or (
            content_length_values
            and not (
                content_length_values[0].isascii()
                and content_length_values[0].isdigit()
            )
        ):
            log.warning(
                "[%s] Rejected invalid Content-Length: %r",
                self.request_id,
                content_length_values,
            )
            body = b"400 Bad Request\n"
            self.send_response_only(400)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            if method != "HEAD":
                self.wfile.write(body)
            return
        content_length = int(content_length_values[0]) if content_length_values else 0

        # Log request start
        log.info(
            "[%s] %s %r %s → %r",
            self.request_id,
            method,
            self.path,
            self.client_address,
            hostname,
        )
        start_time = time.time()

        # Create transfer stats tracker
        transfer_stats = TransferStats(self.request_id, self.client_address, hostname)

        forward_headers = _build_forward_headers(self.headers)

        # Track request body bytes
        if content_length > 0:
            body = self.rfile.read(content_length)
            transfer_stats.bytes_upstream = content_length
        else:
            body = None

        try:
            conn, request_target = proxy_config.open_upstream_http_connection(
                hostname, port, self.path, timeout=30
            )
            # putheader per entry (not conn.request) so repeated headers stay repeated.
            conn.putrequest(
                method, request_target, skip_host=True, skip_accept_encoding=True
            )
            for name, value in forward_headers:
                conn.putheader(name, value)
            if not content_length_values and method in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", "0")  # as conn.request() would
            conn.endheaders(body)
            resp = conn.getresponse()

            self.send_response_only(resp.status)
            has_content_length = False
            resp_headers = resp.getheaders()
            connection_values = [
                v for k, v in resp_headers if k.lower() == "connection"
            ]
            for header, value in _strip_hop_by_hop(resp_headers, connection_values):
                self.send_header(header, value)
                if header.lower() == "content-length":
                    has_content_length = True
            if not has_content_length:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()

            # Track response body bytes
            response_bytes = 0
            if method != "HEAD":
                while chunk := resp.read(8192):
                    self.wfile.write(chunk)
                    response_bytes += len(chunk)

            transfer_stats.bytes_downstream = response_bytes

            # Log request completion
            duration = time.time() - start_time
            log.info(
                "[%s] %s %r %s → %r: %d %.2fs",
                self.request_id,
                method,
                self.path,
                self.client_address,
                hostname,
                resp.status,
                duration,
            )

            # Log transfer statistics if significant data was transferred
            if transfer_stats.get_total_bytes() > 0:
                log.info(
                    "[%s] %s → %r: transferred %d bytes (up: %d, down: %d)",
                    self.request_id,
                    self.client_address,
                    hostname,
                    transfer_stats.get_total_bytes(),
                    transfer_stats.get_upstream_bytes(),
                    transfer_stats.get_downstream_bytes(),
                )

            conn.close()

        except OSError as exc:
            log.warning(
                "[%s] Proxy upstream error for %r: %s",
                self.request_id,
                host_header,
                exc,
            )
            err_body = b"502 Bad Gateway\n"
            self.send_response_only(502)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(err_body)

            # Log error with duration
            duration = time.time() - start_time
            log.warning(
                "[%s] %s %r %s → %r: error after %.2fs: %s",
                self.request_id,
                method,
                self.path,
                self.client_address,
                hostname,
                duration,
                exc,
            )

    def do_GET(self):
        """Serve a static file for STATIC_DOMAIN or proxy GET to the upstream host."""
        if (
            STATIC_DOMAIN
            and self.headers.get("Host", "").split(":")[0] == STATIC_DOMAIN
        ):
            log.info("[%s] STATIC %s %r", self.request_id, "GET", self.path)
            super().do_GET()
        else:
            self._proxy_request("GET")

    def do_HEAD(self):
        """Serve static file headers for STATIC_DOMAIN or proxy HEAD to the upstream host."""
        if (
            STATIC_DOMAIN
            and self.headers.get("Host", "").split(":")[0] == STATIC_DOMAIN
        ):
            log.info("[%s] STATIC %s %r", self.request_id, "HEAD", self.path)
            super().do_HEAD()
        else:
            self._proxy_request("HEAD")

    def do_POST(self):
        """Proxy POST to the upstream host."""
        self._proxy_request("POST")

    def do_PUT(self):
        """Proxy PUT to the upstream host."""
        self._proxy_request("PUT")

    def do_DELETE(self):
        """Proxy DELETE to the upstream host."""
        self._proxy_request("DELETE")

    def do_PATCH(self):
        """Proxy PATCH to the upstream host."""
        self._proxy_request("PATCH")

    def do_OPTIONS(self):
        """Proxy OPTIONS to the upstream host."""
        self._proxy_request("OPTIONS")


def run_static_server():
    """Start the HTTP server and block until it exits."""
    os.makedirs(STATIC_DIR, exist_ok=True)
    handler = partial(HttpProxyHandler, directory=STATIC_DIR)
    httpd = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), handler)
    log.info(
        "Static server on :%d serving '%s'", HTTP_PORT, os.path.abspath(STATIC_DIR)
    )
    httpd.serve_forever()
