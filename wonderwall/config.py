"""Startup validation of environment configuration.

Everything here is side-effect free at import time. main() calls
validate_config() after logging is set up, so every problem is reported
through the configured handlers as one readable message. The resulting Config
is the only place settings are read from the environment: main() passes it to
each service, so startup validation and the running services cannot disagree.
"""

import ipaddress
import logging
import os
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass

from wonderwall.support.host_patterns import TrustedNames, parse_allowed_hosts

PORT_MIN = 1
PORT_MAX = 65535
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


class ConfigError(ValueError):
    """One or more configuration values are invalid."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__(
            "Invalid configuration:\n" + "\n".join(f"  - {e}" for e in errors)
        )


@dataclass(frozen=True)
class Config:
    dns_a_record_ip: str
    dns_port: int
    http_port: int
    https_port: int
    upstream_port: int
    auto_proxy_recheck_seconds: int
    forward_ports: list[tuple[str, int, int]]
    http_upstream_ports: frozenset[int]
    internal_subnet: ipaddress.IPv4Network | ipaddress.IPv6Network | None
    static_dir: str | None
    static_domain: str | None
    allowed_hosts: list[re.Pattern] | None  # None = allow any host
    trusted_dns_domains: TrustedNames
    client_hello_timeout: float
    proxy_url: str | None  # None = no outbound forward proxy
    no_proxy: list[str]
    auto_proxy: bool


DEFAULT_HTTP_UPSTREAM_PORTS = frozenset({80})
DEFAULT_STATIC_DIR = "./static"
DEFAULT_CLIENT_HELLO_TIMEOUT = 10.0
PROXY_ENV_VARS = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy")
NO_PROXY_ENV_VARS = ("NO_PROXY", "no_proxy")
TRUTHY_VALUES = {"1", "true", "yes", "on"}


def parse_dns_a_record_ip(raw: str | None) -> str:
    """Return the cleaned DNS_A_RECORD_IP; raise ValueError if missing or not IPv4.

    Shared by validate_config() and the DNS thread so both see the same value.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("DNS_A_RECORD_IP is required")
    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError(f"DNS_A_RECORD_IP={text!r} is not an IPv4 address") from None
    return text


def parse_internal_subnet(
    raw: str | None,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Return the INTERNAL_SUBNET network, None if unset/blank; raise ValueError if invalid.

    Shared by validate_config() and the DNS thread so both see the same value.
    """
    text = (raw or "").strip()
    if not text:
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError as e:
        raise ValueError(f"INTERNAL_SUBNET={text!r} is not a valid CIDR: {e}") from None


def parse_static_dir(raw: str | None) -> str:
    """Return STATIC_DIR with surrounding whitespace removed; blank means the default."""
    return (raw or "").strip() or DEFAULT_STATIC_DIR


def prepare_static_dir(raw: str | None) -> str:
    """Return the cleaned STATIC_DIR after creating it; raise ValueError if unusable.

    Shared by validate_config() and the HTTP thread so both see the same value.
    """
    path = parse_static_dir(raw)
    try:
        os.makedirs(path, exist_ok=True)
    except OSError as e:
        raise ValueError(f"STATIC_DIR={path!r} cannot be created: {e}") from None
    if not os.access(path, os.R_OK | os.X_OK):
        raise ValueError(f"STATIC_DIR={path!r} is not readable")
    return path


def parse_static_domain(raw: str | None) -> str | None:
    """Return STATIC_DOMAIN: unset means the static domain is disabled."""
    if raw is None:
        return None
    return raw.strip() or None


def parse_client_hello_timeout(raw: str | None, errors: list[str]) -> float:
    """Parse CLIENT_HELLO_TIMEOUT (seconds, > 0), appending to `errors` if invalid."""
    text = (raw or "").strip()
    if not text:
        return DEFAULT_CLIENT_HELLO_TIMEOUT
    try:
        value = float(text)
    except ValueError:
        errors.append(f"CLIENT_HELLO_TIMEOUT={raw!r} is not a number of seconds")
        return DEFAULT_CLIENT_HELLO_TIMEOUT
    if not 0 < value < float("inf"):
        errors.append(f"CLIENT_HELLO_TIMEOUT={value} must be greater than 0")
        return DEFAULT_CLIENT_HELLO_TIMEOUT
    return value


def first_nonempty_env(names: tuple[str, ...], env: Mapping[str, str]) -> str | None:
    """Return the value of the first name in names with a non-empty value in env, or None."""
    for name in names:
        value = env.get(name)
        if value:
            return value
    return None


def parse_proxy_url(env: Mapping[str, str]) -> str | None:
    """Return the configured forward-proxy URL, or None if none is set.

    Checks HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy in that order --
    uppercase before lowercase, https-related before http-related, matching
    curl's precedence -- and returns the first non-empty value found. Unlike
    curl, this is a single flattened priority list rather than "pick a proxy
    per scheme": this deployment only ever has one upstream egress proxy, so
    there's no need to distinguish which scheme selected it.
    """
    return first_nonempty_env(PROXY_ENV_VARS, env)


def parse_no_proxy(raw: str | None) -> list[str]:
    """Parse a NO_PROXY env var into a list of lowercased hostname/suffix entries.

    Entries are comma-separated; surrounding whitespace and an optional
    leading '.' are stripped (so '.example.com' and 'example.com' are
    equivalent). A bare '*' entry is passed through as-is -- see
    proxy_config.hostname_bypasses_proxy() for how it's handled. host:port
    entries are not specially parsed: the port stays part of the string and
    will simply fail to match a bare hostname later (port-aware matching is
    out of scope).
    """
    if not raw:
        return []
    return [p.strip().lstrip(".").lower() for p in raw.split(",") if p.strip()]


def parse_bool_flag(raw: str | None) -> bool:
    """Return True if raw is a recognized truthy value (case-insensitive)."""
    return (raw or "").strip().lower() in TRUTHY_VALUES


def parse_log_level(raw: str | None) -> int | None:
    """Return the numeric level for a case-insensitive name, or None if invalid.

    Unset or empty means INFO.
    """
    name = (raw or "").strip().upper()
    if not name:
        return logging.INFO
    if name not in LOG_LEVELS:
        return None
    return getattr(logging, name)


def parse_log_file(raw: str | None) -> str | None:
    """Treat an unset, empty or whitespace-only LOG_FILE as no file."""
    return (raw or "").strip() or None


def _parse_int(
    name: str,
    raw: str | None,
    default: int,
    minimum: int,
    maximum: int | None,
    errors: list[str],
) -> int:
    text = (raw or "").strip()
    if not text:
        return default
    bounds = f"{minimum}-{maximum}" if maximum is not None else f">= {minimum}"
    try:
        value = int(text)
    except ValueError:
        errors.append(f"{name}={raw!r} is not an integer (expected {bounds})")
        return default
    if value < minimum or (maximum is not None and value > maximum):
        errors.append(f"{name}={value} is out of range (expected {bounds})")
        return default
    return value


def parse_http_upstream_ports(raw: str | None, errors: list[str]) -> frozenset[int]:
    """Parse HTTP_UPSTREAM_PORT, a comma-separated list of single ports (no ranges).

    Unset or blank means the default (port 80 only). Every empty, non-integer or
    out-of-range entry is appended to `errors`; ranges such as "80-90" are non-integer
    and so rejected. Returns the default if any entry is invalid.
    """
    if not (raw or "").strip():
        return DEFAULT_HTTP_UPSTREAM_PORTS

    ports: set[int] = set()
    invalid = False
    for raw_entry in raw.split(","):
        entry = raw_entry.strip()
        if not (entry.isascii() and entry.isdigit()):
            errors.append(
                f"HTTP_UPSTREAM_PORT entry {entry!r}: expected a single port number (ranges are not supported)"
            )
            invalid = True
        elif not PORT_MIN <= int(entry) <= PORT_MAX:
            errors.append(
                f"HTTP_UPSTREAM_PORT entry {entry!r}: port must be in {PORT_MIN}-{PORT_MAX}"
            )
            invalid = True
        else:
            ports.add(int(entry))
    return DEFAULT_HTTP_UPSTREAM_PORTS if invalid else frozenset(ports)


def parse_forward_ports(
    raw: str | None, errors: list[str]
) -> list[tuple[str, int, int]]:
    """Parse FORWARD_PORTS into (host, listen_port, target_port) triples.

    Each comma-separated entry is "HOST:SOURCE_PORT:DESTINATION_PORT". Every
    malformed entry (wrong field count, empty host, non-integer or out-of-range
    port) and every duplicate listen port is appended to `errors`.
    """
    if not raw:
        return []

    seen_listen_ports: set[int] = set()
    triples: list[tuple[str, int, int]] = []
    for raw_entry in raw.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue

        fields = entry.split(":")
        if len(fields) != 3:
            errors.append(
                f"FORWARD_PORTS entry {entry!r}: expected HOST:SOURCE_PORT:DESTINATION_PORT"
            )
            continue

        host = fields[0].strip()
        if not host:
            errors.append(f"FORWARD_PORTS entry {entry!r}: host must not be empty")
            continue

        try:
            listen_port = int(fields[1].strip())
            target_port = int(fields[2].strip())
        except ValueError:
            errors.append(f"FORWARD_PORTS entry {entry!r}: ports must be integers")
            continue

        if not (
            PORT_MIN <= listen_port <= PORT_MAX and PORT_MIN <= target_port <= PORT_MAX
        ):
            errors.append(
                f"FORWARD_PORTS entry {entry!r}: ports must be in {PORT_MIN}-{PORT_MAX}"
            )
            continue

        if listen_port in seen_listen_ports:
            errors.append(
                f"FORWARD_PORTS entry {entry!r}: duplicate listen port {listen_port}"
            )
            continue

        seen_listen_ports.add(listen_port)
        triples.append((host, listen_port, target_port))

    return triples


def check_bind_preconditions(config: Config) -> None:
    """Raise ConfigError if the DNS (UDP) or HTTP (TCP) listen port cannot be bound.

    Run before the service threads start so a bind failure stops startup with a
    clear message instead of silently killing one service.

    We skip checking HTTPS here as asyncio will handle that for us when we start the server.
    """
    errors: list[str] = []
    for name, kind, port in (
        ("DNS_PORT", socket.SOCK_DGRAM, config.dns_port),
        ("HTTP_PORT", socket.SOCK_STREAM, config.http_port),
    ):
        with socket.socket(socket.AF_INET, kind) as s:
            if kind == socket.SOCK_STREAM:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("0.0.0.0", port))
            except OSError as e:
                errors.append(f"{name}={port} cannot be bound: {e}")
    if errors:
        raise ConfigError(errors)


def validate_config(environ: Mapping[str, str] | None = None) -> Config:
    """Validate all environment settings, raising one ConfigError listing every problem."""
    env = os.environ if environ is None else environ
    errors: list[str] = []

    if parse_log_level(env.get("LOG_LEVEL")) is None:
        errors.append(
            f"LOG_LEVEL={env.get('LOG_LEVEL')!r} is not valid (expected one of {', '.join(LOG_LEVELS)})"
        )

    dns_a_record_ip = ""
    try:
        dns_a_record_ip = parse_dns_a_record_ip(env.get("DNS_A_RECORD_IP"))
    except ValueError as e:
        errors.append(str(e))

    dns_port = _parse_int(
        "DNS_PORT", env.get("DNS_PORT"), 53, PORT_MIN, PORT_MAX, errors
    )
    http_port = _parse_int(
        "HTTP_PORT", env.get("HTTP_PORT"), 80, PORT_MIN, PORT_MAX, errors
    )
    https_port = _parse_int(
        "HTTPS_PORT", env.get("HTTPS_PORT"), 443, PORT_MIN, PORT_MAX, errors
    )
    upstream_port = _parse_int(
        "UPSTREAM_PORT", env.get("UPSTREAM_PORT"), 443, PORT_MIN, PORT_MAX, errors
    )
    recheck = _parse_int(
        "AUTO_PROXY_RECHECK_SECONDS",
        env.get("AUTO_PROXY_RECHECK_SECONDS"),
        30,
        0,
        None,
        errors,
    )

    http_upstream_ports = parse_http_upstream_ports(
        env.get("HTTP_UPSTREAM_PORT"), errors
    )

    forward_ports = parse_forward_ports(env.get("FORWARD_PORTS"), errors)
    all_reserved = {
        "DNS server": dns_port,
        "HTTP proxy": http_port,
        "SNI proxy": https_port,
    }
    for _, listen_port, _ in forward_ports:
        for name, reserved in all_reserved.items():
            if listen_port == reserved:
                errors.append(
                    f"FORWARD_PORTS listen port {listen_port} collides with the {name} port ({reserved})"
                )

    internal_subnet = None
    try:
        internal_subnet = parse_internal_subnet(env.get("INTERNAL_SUBNET"))
    except ValueError as e:
        errors.append(str(e))

    static_domain = parse_static_domain(env.get("STATIC_DOMAIN"))

    if static_domain:
        static_dir = parse_static_dir(env.get("STATIC_DIR"))
        try:
            static_dir = prepare_static_dir(env.get("STATIC_DIR"))
        except ValueError as e:
            errors.append(str(e))
    else:
        static_dir = None

    allowed_hosts = parse_allowed_hosts(env.get("ALLOWED_HOSTS"))
    trusted_dns_domains = TrustedNames.parse(env.get("TRUSTED_DNS_DOMAINS"))
    client_hello_timeout = parse_client_hello_timeout(
        env.get("CLIENT_HELLO_TIMEOUT"), errors
    )
    proxy_url = parse_proxy_url(env)
    no_proxy = parse_no_proxy(first_nonempty_env(NO_PROXY_ENV_VARS, env))
    auto_proxy = parse_bool_flag(env.get("AUTO_PROXY"))

    if errors:
        raise ConfigError(errors)

    return Config(
        dns_a_record_ip=dns_a_record_ip,
        dns_port=dns_port,
        http_port=http_port,
        https_port=https_port,
        upstream_port=upstream_port,
        auto_proxy_recheck_seconds=recheck,
        forward_ports=forward_ports,
        http_upstream_ports=http_upstream_ports,
        internal_subnet=internal_subnet,
        static_dir=static_dir,
        static_domain=static_domain,
        allowed_hosts=allowed_hosts,
        trusted_dns_domains=trusted_dns_domains,
        client_hello_timeout=client_hello_timeout,
        proxy_url=proxy_url,
        no_proxy=no_proxy,
        auto_proxy=auto_proxy,
    )
