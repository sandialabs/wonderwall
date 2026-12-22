# Wonderwall

Wonderwall is a single container that runs three network services together:

- **SNI proxy** (`:443`) — passes through TLS traffic to upstream servers based on hostname, without decrypting it
- **DNS server** (`:53`) — resolves A-record queries to a single configurable IP (only for names matched by `ALLOWED_HOSTS`, if set)
- **HTTP proxy** (`:80`) — proxies HTTP traffic to upstream servers, optionally serving static files for a specific domain

Together these services let you stand up a self-contained network environment where all hostnames resolve to your container and TLS traffic is routed transparently to real upstreams.

## How It Works

### SNI Proxy (`:443`)

Reads the TLS ClientHello packet to extract the SNI hostname, then opens a connection to the same hostname on the upstream port and relays bytes in both directions — no decryption, no certificate involved. Connections can be restricted to a hostname allowlist and a specific domain can be reserved for local static content instead of proxying.

### DNS Server (`:53`)

Returns `DNS_A_RECORD_IP` for every A-record query, causing all hostnames to resolve to the container. Other record types receive an empty NOERROR response.

If `ALLOWED_HOSTS` is set, an A query for a name that does not match `ALLOWED_HOSTS` gets an empty NOERROR response (note the caveat for `TRUSTED_DNS_DOMAINS` below). Clients therefore fail at name resolution for non-allowed hosts and never connect to the HTTP or SNI proxy.

If `INTERNAL_SUBNET` is set and the name matches `ALLOWED_HOSTS` or `TRUSTED_DNS_DOMAINS`, the server attempts to resolve the queried hostname using the system resolver. If any resolved address falls within that subnet, the real address is returned instead of `DNS_A_RECORD_IP`, allowing clients to reach internal services directly without being proxied. For example, with a `TRUSTED_DNS_DOMAINS` value of `<single-label>` and `INTERNAL_SUBNET=172.128.0.0/24`, `my-service` (a single-label name) can resolve to `172.128.0.23` (assuming `my-service` can be found at that IP) even if it is not in `ALLOWED_HOSTS`. Configure `INTERNAL_SUBNET` and `TRUSTED_DNS_DOMAINS` so that they cover only services sandboxed clients may reach directly. If the resolution of a name matching `TRUSTED_DNS_DOMAINS` does not result in an address in `INTERNAL_SUBNET` and the domain is not allowed by `ALLOWED_HOSTS`, the server will respond with an empty `NOERROR` response.

`TRUSTED_DNS_DOMAINS` is used to manage hostnames that appear on the sandboxed network, and can be safely queried without allowing a DNS exfiltration attack. It prevents sandboxed clients from smuggling data past the allowlist by encoding it in query labels (e.g. `<chunk>.exfil.attacker.net`) sent to an attacker-controlled nameserver. `TRUSTED_DNS_DOMAINS` defaults to single-label names (such as `postgres`), and `*.internal`. Users should typically name
services in their `docker-compose.yml` files with single label names, or with the `.internal` suffix, and avoid modifying `TRUSTED_DNS_DOMAINS`. Prefer adding entries to
`ALLOWED_HOSTS` instead if `TRUSTED_DNS_DOMAINS` default cannot cover your service name.

The system resolver is only consulted for names that match `ALLOWED_HOSTS` or `TRUSTED_DNS_DOMAINS`. Any other name gets an empty `NOERROR` answer and no outbound lookup. Rejected DNS requests are logged by Wonderwall.

Use `ALLOWED_HOSTS` to manage domains you trust. Do not add untrusted search domains in the Wonderwall host's `resolv.conf` (they could expand single-label names).

### HTTP Proxy (`:80`)

Forwards HTTP requests to the upstream host named in the `Host` header. If `STATIC_DOMAIN` is set, requests for that domain are served from `STATIC_DIR` instead of being proxied; that domain is also excluded from TLS proxying. If `STATIC_DOMAIN` is not set, all requests are proxied. Proxied domains can be restricted to an allowlist via `ALLOWED_HOSTS`, and the upstream ports a client may name in the `Host` header via `HTTP_UPSTREAM_PORT` (default: port `80` only). A request for any other port is rejected with `403` and logged; a `Host` port that is not a number in 1-65535 is rejected with `400`. IPv6 literal `Host` values (e.g. `[fd00::5]:8080`) are not supported and are rejected with `400`. Requests are only served from `STATIC_DIR` when there is exactly one valid `Host` header; a malformed or repeated `Host` gets `400`.

Request handling notes and limitations:

- **Chunked request bodies are not supported.** A request carrying a `Transfer-Encoding` header (e.g. `Transfer-Encoding: chunked`, as used by some streaming uploads) is rejected with `501 Not Implemented` and the connection is closed. Clients must send a `Content-Length` instead. A request carrying both `Transfer-Encoding` and `Content-Length` is rejected with `400`. Chunked *responses* from upstream are unaffected.
- Requests with more than one `Content-Length` header, or a `Content-Length` that is not a plain non-negative integer, or more than one `Host` header, are rejected with `400`.
- Repeated request headers (e.g. `Cookie`) are forwarded as received. Hop-by-hop headers, including any header named in `Connection`, are removed (RFC 9110 section 7.6.1).

### Port Forwarding

If `FORWARD_PORTS` is set, wonderwall listens on each configured port and relays raw TCP traffic to the configured host — no protocol awareness, so this works for Postgres, Redis, or any other TCP service reachable from the container. This lets a sandboxed container reach host-side (or other) services even though it can otherwise only see wonderwall's DNS/HTTP/HTTPS ports. Each comma-separated entry is `HOST:SOURCE_PORT:DESTINATION_PORT` (forwards `SOURCE_PORT` to `DESTINATION_PORT` on `HOST`). Listen ports must not collide with the DNS, HTTP, or SNI proxy ports. A malformed entry (wrong number of fields, empty host, non-integer or out-of-range port) or a duplicate listen port is a configuration error: wonderwall logs it and exits at startup rather than skipping the entry.

## Configuration

All configuration is via environment variables. Values are validated at startup; if any are invalid, wonderwall logs one error listing every problem and exits with a non-zero status.

| Variable | Default | Description |
|---|---|---|
| `DNS_A_RECORD_IP` | *(required)* | IPv4 address returned for DNS A-record queries (when `ALLOWED_HOSTS` is set, only for names that match it) |
| `INTERNAL_SUBNET` | *(unset)* | CIDR subnet (e.g. `172.128.0.0/24`). When set, A-record queries for allowed or trusted names (see `TRUSTED_DNS_DOMAINS`) that resolve to an address within this subnet return the real address instead of `DNS_A_RECORD_IP`. Trusted names get this answer even if they are not in `ALLOWED_HOSTS` |
| `TRUSTED_DNS_DOMAINS` | `<single-label>,*.internal` | Comma-separated wildcard patterns (same syntax as `ALLOWED_HOSTS`) the system resolver may be asked about even when not in `ALLOWED_HOSTS`; only relevant when `INTERNAL_SUBNET` is set. The token `<single-label>` trusts names without dots. Add e.g. `*.corp.example.com` for other internal domains. Set to an empty string to trust nothing beyond `ALLOWED_HOSTS` |
| `DNS_PORT` | `53` | DNS listening port (1-65535) |
| `HTTP_PORT` | `80` | HTTP proxy listening port (1-65535) |
| `HTTPS_PORT` | `443` | SNI proxy listening port (1-65535) |
| `STATIC_DIR` | `./static` | Directory to serve over HTTP when `STATIC_DOMAIN` is set. Directory is created at startup if missing and `STATIC_DOMAIN` is set. |
| `STATIC_DOMAIN` | unset | Requests for this domain are served as static files; all other HTTP requests are proxied. If unset, all HTTP traffic is proxied. Also excluded from TLS proxying. |
| `ALLOWED_HOSTS` | *(allow all)* | Comma-separated wildcard patterns; only matching hostnames are proxied (applies to both HTTP and TLS) and answered by DNS. Non-matching names get an empty DNS answer, so clients fail at resolution. With `INTERNAL_SUBNET` set, `TRUSTED_DNS_DOMAINS` names that resolve into the subnet are answered even if they do not match. `*.example.com` matches subdomains at any depth; `pre*.example.com` matches within a single label only. |
| `CLIENT_HELLO_TIMEOUT` | `10` | Seconds (> 0) to wait for a client's complete TLS ClientHello before closing the connection |
| `UPSTREAM_PORT` | `443` | Port (1-65535) used when connecting to upstream TLS servers |
| `HTTP_UPSTREAM_PORT` | `80` | Comma-separated list of upstream ports (1-65535) that proxied HTTP requests may use, e.g. `80,8080`. Ranges are not supported. The port comes from the `Host` header (80 if absent); other ports get `403`. Invalid entries abort startup. Separate from `UPSTREAM_PORT`, which is for TLS |
| `FORWARD_PORTS` | *(unset)* | Comma-separated TCP port forwards. Each entry is `HOST:SOURCE_PORT:DESTINATION_PORT`, forwarding `SOURCE_PORT` to `DESTINATION_PORT` on `HOST`. Listen (source) ports must not collide with `DNS_PORT`, `HTTP_PORT`, or `HTTPS_PORT`. Invalid entries abort startup |
| `LOG_LEVEL` | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` (case-insensitive) |
| `LOG_FILE` | *(unset)* | If set and non-empty, log output is also written to this file in addition to stdout |
| `HTTPS_PROXY` / `https_proxy` / `HTTP_PROXY` / `http_proxy` | *(unset)* | Upstream forward proxy URL for wonderwall's own outbound connections. Checked in that order (uppercase before lowercase, https before http); the first non-empty value wins |
| `NO_PROXY` / `no_proxy` | *(unset)* | Comma-separated hostnames/domain suffixes (or `*` for all) to bypass the forward proxy for |
| `AUTO_PROXY` | `false` | For systems that move on and off a corporate network. When enabled, a forward proxy whose host can't be resolved is treated as "not on the corporate network" and the connection goes direct instead of failing. See [Moving on and off a corporate proxy](#moving-on-and-off-a-corporate-proxy) before enabling. |
| `AUTO_PROXY_RECHECK_SECONDS` | `30` | While `AUTO_PROXY` is enabled, how long to skip a proxy that was just found unresolvable before retrying it. Must be a non-negative integer |

### Moving on and off a corporate proxy

`AUTO_PROXY` exists so the same wonderwall configuration works whether or not the machine is currently behind a corporate forward proxy (for example, a laptop that moves between the office network and home). With it enabled, wonderwall uses the proxy whenever the proxy hostname resolves, and connects directly when it doesn't. After a failed lookup the proxy is skipped for `AUTO_PROXY_RECHECK_SECONDS` and then tried again, so wonderwall picks the proxy back up when you return to the corporate network.

This is a convenience for roaming systems, not a security control, and it is not a way to defeat the proxy. Only enable it where connecting directly is acceptable whenever the proxy is unreachable. If your forward proxy is a mandatory filtering or logging control that traffic must never bypass, leave `AUTO_PROXY` disabled so that an unresolvable proxy fails the connection instead.

Notes on behavior:

- Only a failure to resolve the proxy hostname triggers the direct fallback. Other proxy failures (connection refused, non-200 `CONNECT` response) still fail the request.
- The fallback applies to all proxied destinations while the recheck window is active, not per destination.
- `NO_PROXY` entries are hostnames and domain suffixes (or `*`) matched literally. Curl-only keywords such as `localnets` are not understood and have no effect.

## Running with Docker

Docker images of wonderwall are published to the GitHub Container Registry:

```sh
docker pull ghcr.io/sandialabs/wonderwall:0.4
```

Or build locally from source:

```sh
docker build -t wonderwall .
```

```sh
docker run \
  -e DNS_A_RECORD_IP=<your-container-ip> \
  -p 53:53/udp \
  -p 80:80 \
  -p 443:443 \
  ghcr.io/sandialabs/wonderwall:0.4
```

To forward to `host.docker.internal` in `FORWARD_PORTS` on Linux (Docker Engine), also pass `--add-host=host.docker.internal:host-gateway` so that hostname resolves to the host machine — Docker Desktop on Mac/Windows provides this DNS name automatically.

Static files can be mounted into the container:

```sh
docker run \
  -e DNS_A_RECORD_IP=<your-container-ip> \
  -v /path/to/files:/app/static \
  -p 53:53/udp -p 80:80 -p 443:443 \
  wonderwall
```

## Docker Compose Example

`docker-compose.yml` is an example that places wonderwall on an isolated internal network with a `curl` sidecar configured to use it as its DNS resolver.

```sh
docker compose up
# Fails, example.com is not an allowed domain in the example `docker-compose.yml`
docker compose exec curl curl https://example.com
# Succeeds, www.google.com is a allowed via wildcard (*.google.com)
docker compose exec curl curl https://www.google.com
```

The compose file accepts two variables:

| Variable | Default | Description |
|---|---|---|
| `WONDERWALL_IP` | `172.128.0.128` | IP assigned to the wonderwall container |
| `INTERNAL_SUBNET` | `172.128.0.0/24` | Subnet for the isolated internal network |

## Development

Dependencies are managed with [Poetry](https://python-poetry.org/).

```sh
poetry install
poetry run pytest
```
