"""Static file HTTP server."""

import http.client
import logging
import os
import time
import uuid
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

from wonderwall import proxy_config
from wonderwall.config import Config
from wonderwall.support.hostname import HostHeaderError, parse_host_header
from wonderwall.transfer_stats import TransferStats

log = logging.getLogger(__name__)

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


def strip_hop_by_hop_headers(items, connection_values) -> list[tuple[str, str]]:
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
    return strip_hop_by_hop_headers(headers.items(), headers.get_all("Connection", []))


class HttpProxyHandler(SimpleHTTPRequestHandler):
    """HTTP request handler that serves static files for STATIC_DOMAIN and proxies all other requests."""

    protocol_version = "HTTP/1.1"

    def __init__(self, *args, config: Config, **kwargs):
        self.config = config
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
        host_error = None
        if len(self.headers.get_all("Host", [])) > 1:
            # The allow-list checks one Host value; forwarding another would bypass it.
            host_error = "duplicate Host"
        else:
            try:
                hostname, port = parse_host_header(host_header)
            except HostHeaderError as e:
                host_error = e.reason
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

        if self.config.allowed_hosts is not None and not any(
            p.fullmatch(hostname) for p in self.config.allowed_hosts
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

        if port not in self.config.http_upstream_ports:
            log.warning(
                "[%s] Upstream port not allowed: %d (host %r)",
                self.request_id,
                port,
                hostname,
            )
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

        # Once the status line and headers are on the wire, an error can no longer be
        # reported with a 502: it would land inside the body already announced to the
        # client. From that point the only safe reaction is to abort the connection.
        headers_sent = False
        conn = None
        response_bytes = 0
        try:
            conn, request_target = proxy_config.open_upstream_http_connection(
                self.config, hostname, port, self.path, timeout=30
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
            for header, value in strip_hop_by_hop_headers(
                resp_headers, connection_values
            ):
                self.send_header(header, value)
                if header.lower() == "content-length":
                    has_content_length = True
            if not has_content_length:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            headers_sent = True

            # Track response body bytes
            if method != "HEAD":
                # read1 relays what has arrived instead of blocking for a full block,
                # so a slow or failing upstream does not hold back bytes it sent.
                while chunk := resp.read1(8192):
                    self.wfile.write(chunk)
                    response_bytes += len(chunk)
                # read1() returns b"" instead of raising when the upstream closes
                # before Content-Length is reached; resp.length is what is missing.
                if resp.length:
                    raise http.client.IncompleteRead(b"", resp.length)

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

        except (OSError, http.client.HTTPException) as exc:
            if headers_sent:
                # Close without writing anything more; the client sees the body end
                # short of Content-Length (or the connection drop) and knows it failed.
                self.close_connection = True
                transfer_stats.bytes_downstream = response_bytes
                log.warning(
                    "[%s] Upstream error after response headers sent for %r; "
                    "aborting client connection: %s",
                    self.request_id,
                    host_header,
                    exc,
                )
            else:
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
        finally:
            if conn is not None:
                conn.close()

    def _is_static_request(self) -> bool:
        """Return True if the request's single, valid Host names STATIC_DOMAIN.

        Malformed or duplicate Host values never match, so they fall through to
        _proxy_request, which rejects them with 400.
        """
        if not self.config.static_domain:
            return False
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1:
            return False
        try:
            hostname, _port = parse_host_header(hosts[0])
        except HostHeaderError:
            return False
        return hostname.lower() == self.config.static_domain.lower()

    def do_GET(self):
        """Serve a static file for STATIC_DOMAIN or proxy GET to the upstream host."""
        if self._is_static_request():
            log.info("[%s] STATIC %s %r", self.request_id, "GET", self.path)
            super().do_GET()
        else:
            self._proxy_request("GET")

    def do_HEAD(self):
        """Serve static file headers for STATIC_DOMAIN or proxy HEAD to the upstream host."""
        if self._is_static_request():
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


def run_http_proxy_and_static_server(config: Config):
    """Start the HTTP server and block until it exits."""
    if config.static_domain:
        serve_directory = config.static_dir
    else:
        serve_directory = "/dev/null"

    handler = partial(HttpProxyHandler, directory=serve_directory, config=config)
    httpd = ThreadingHTTPServer(("0.0.0.0", config.http_port), handler)

    if config.static_domain:
        log.info(
            "HTTP gateway server + file server on :%d serving '%s'",
            config.http_port,
            os.path.abspath(config.static_dir),
        )
    else:
        log.info("Static file server disabled.")
        log.info(
            "HTTP gateway server on :%d",
            config.http_port,
        )
    httpd.serve_forever()
