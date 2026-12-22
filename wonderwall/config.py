"""Startup validation of environment configuration.

Everything here is side-effect free at import time. main() calls
validate_config() after logging is set up, so every problem is reported
through the configured handlers as one readable message.
"""

import ipaddress
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass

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
    upstream_port: int
    auto_proxy_recheck_seconds: int
    forward_ports: list[tuple[str, int, int]]


def env_int(name: str, default: int, minimum: int, maximum: int | None = None) -> int:
    """Read an integer env var for import-time use; never raises.

    Falls back to `default` for unparseable or out-of-range values --
    validate_config() reports those properly once logging is configured.
    """
    try:
        value = int(os.getenv(name) or default)
    except ValueError:
        return default
    if value < minimum or (maximum is not None and value > maximum):
        return default
    return value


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


def validate_config(
    environ: Mapping[str, str] | None = None,
    reserved_ports: Mapping[str, int] | None = None,
) -> Config:
    """Validate all environment settings, raising one ConfigError listing every problem.

    `reserved_ports` maps a service name to a port that FORWARD_PORTS must not use.
    """
    env = os.environ if environ is None else environ
    errors: list[str] = []

    if parse_log_level(env.get("LOG_LEVEL")) is None:
        errors.append(
            f"LOG_LEVEL={env.get('LOG_LEVEL')!r} is not valid (expected one of {', '.join(LOG_LEVELS)})"
        )

    dns_a_record_ip = (env.get("DNS_A_RECORD_IP") or "").strip()
    if not dns_a_record_ip:
        errors.append("DNS_A_RECORD_IP is required")
    else:
        try:
            ipaddress.IPv4Address(dns_a_record_ip)
        except ValueError:
            errors.append(f"DNS_A_RECORD_IP={dns_a_record_ip!r} is not an IPv4 address")

    dns_port = _parse_int(
        "DNS_PORT", env.get("DNS_PORT"), 53, PORT_MIN, PORT_MAX, errors
    )
    http_port = _parse_int(
        "HTTP_PORT", env.get("HTTP_PORT"), 80, PORT_MIN, PORT_MAX, errors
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

    forward_ports = parse_forward_ports(env.get("FORWARD_PORTS"), errors)
    for _, listen_port, _ in forward_ports:
        for name, reserved in (reserved_ports or {}).items():
            if listen_port == reserved:
                errors.append(
                    f"FORWARD_PORTS listen port {listen_port} collides with the {name} port ({reserved})"
                )

    if errors:
        raise ConfigError(errors)

    return Config(
        dns_a_record_ip=dns_a_record_ip,
        dns_port=dns_port,
        http_port=http_port,
        upstream_port=upstream_port,
        auto_proxy_recheck_seconds=recheck,
        forward_ports=forward_ports,
    )
