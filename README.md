# Wonderwall

Wonderwall is a single container that runs three network services together:

- **SNI proxy** (`:443`) — passes through TLS traffic to upstream servers based on hostname, without decrypting it
- **DNS server** (`:53`) — resolves all A-record queries to a single configurable IP
- **HTTP proxy** (`:80`) — proxies HTTP traffic to upstream servers, optionally serving static files for a specific domain

Together these services let you stand up a self-contained network environment where all hostnames resolve to your container and TLS traffic is routed transparently to real upstreams.

## How It Works

### SNI Proxy (`:443`)

Reads the TLS ClientHello packet to extract the SNI hostname, then opens a connection to the same hostname on the upstream port and relays bytes in both directions — no decryption, no certificate involved. Connections can be restricted to a hostname allowlist and a specific domain can be reserved for local static content instead of proxying.

### DNS Server (`:53`)

Returns `DNS_A_RECORD_IP` for every A-record query, causing all hostnames to resolve to the container. Other record types receive an empty NOERROR response.

If `INTERNAL_SUBNET` is set, the server first attempts to resolve the queried hostname using the system resolver. If any resolved address falls within that subnet, the real address is returned instead of `DNS_A_RECORD_IP`, allowing clients to reach internal services directly without being proxied.

### HTTP Proxy (`:80`)

Forwards HTTP requests to the upstream host named in the `Host` header. If `STATIC_DOMAIN` is set, requests for that domain are served from `STATIC_DIR` instead of being proxied; that domain is also excluded from TLS proxying. If `STATIC_DOMAIN` is not set, all requests are proxied. Proxied domains can be restricted to an allowlist via `ALLOWED_HOSTS`.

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
| `DNS_A_RECORD_IP` | *(required)* | IPv4 address returned for all DNS A-record queries |
| `INTERNAL_SUBNET` | *(unset)* | CIDR subnet (e.g. `172.128.0.0/24`). When set, A-record queries that resolve to an address within this subnet return the real address instead of `DNS_A_RECORD_IP` |
| `DNS_PORT` | `53` | DNS listening port (1-65535) |
| `HTTP_PORT` | `80` | HTTP proxy listening port (1-65535) |
| `STATIC_DIR` | `./static` | Directory to serve over HTTP when `STATIC_DOMAIN` is set |
| `STATIC_DOMAIN` | *(system hostname)* | Requests for this domain are served as static files; all other HTTP requests are proxied. If unset, all HTTP traffic is proxied. Also excluded from TLS proxying. |
| `ALLOWED_HOSTS` | *(allow all)* | Comma-separated wildcard patterns; only matching hostnames are proxied (applies to both HTTP and TLS). `*.example.com` matches subdomains at any depth; `pre*.example.com` matches within a single label only. |
| `UPSTREAM_PORT` | `443` | Port (1-65535) used when connecting to upstream TLS servers |
| `FORWARD_PORTS` | *(unset)* | Comma-separated TCP port forwards. Each entry is `HOST:SOURCE_PORT:DESTINATION_PORT`, forwarding `SOURCE_PORT` to `DESTINATION_PORT` on `HOST`. Listen (source) ports must not collide with `DNS_PORT`, `HTTP_PORT`, or the SNI proxy port (443). Invalid entries abort startup |
| `LOG_LEVEL` | `INFO` | Logging verbosity: `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` (case-insensitive) |
| `LOG_FILE` | *(unset)* | If set and non-empty, log output is also written to this file in addition to stdout |
| `HTTPS_PROXY` / `https_proxy` / `HTTP_PROXY` / `http_proxy` | *(unset)* | Upstream forward proxy URL for wonderwall's own outbound connections. Checked in that order (uppercase before lowercase, https before http); the first non-empty value wins |
| `NO_PROXY` / `no_proxy` | *(unset)* | Comma-separated hostnames/domain suffixes (or `*` for all) to bypass the forward proxy for |
| `AUTO_PROXY` | `false` | If enabled, falls back to a direct connection when the forward proxy host can't be resolved, instead of failing |
| `AUTO_PROXY_RECHECK_SECONDS` | `30` | While `AUTO_PROXY` is enabled, how long to skip a proxy that was just found unresolvable before retrying it. Must be a non-negative integer |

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
docker compose exec curl curl https://example.com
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
