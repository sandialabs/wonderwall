# Changelog

## v0.4.2

- Fixes an issue where the HTTP gateway could be redirected to a disallowed domain.
- Fixes log injection through the TLS SNI and HTTP `Host` header: client-derived values are now logged with `repr`-style escaping, and SNI / `Host` values that are not valid hostnames are rejected (invalid SNI is treated as missing; invalid `Host` returns 400).
- Fixes an issue where the SNI peeking for HTTPS proxy didn't peek at enough bytes to accurately read the hostname in some scenarios.
- Validates all environment configuration at startup and reports every problem as one readable error instead of a traceback: `LOG_LEVEL` is case-insensitive, an empty `LOG_FILE` is treated as unset, `DNS_A_RECORD_IP` must be IPv4, and `DNS_PORT`, `HTTP_PORT`, `UPSTREAM_PORT` and `AUTO_PROXY_RECHECK_SECONDS` are range-checked.
- Malformed or duplicate `FORWARD_PORTS` entries now stop startup with an error in the log instead of being silently skipped.
- Fixes an issue where the HTTP proxy collapsed repeated request headers (e.g. `Cookie`) to the last value; repeated headers are now forwarded as received.
- Fixes request smuggling through duplicate or malformed `Content-Length` headers in the HTTP proxy; such requests, and requests with more than one `Host` header, now return 400.
- HTTP proxy now removes headers named in `Connection` (RFC 9110 section 7.6.1) from requests and responses.
- **Breaking Change:** HTTP requests with a `Transfer-Encoding` header (chunked uploads) are now rejected with 501 and the connection is closed, instead of being forwarded with an empty body and desynchronizing the connection. Chunked request bodies are not supported; clients must send `Content-Length`. Requests with both headers return 400.
- General project cleanup and refactor of test code.
- Updates dependencies.
