"""DNS server — answers all A queries with a configured IP."""

import ipaddress
import logging
import re
import socket

from nserver import A, NameServer, Query
from nserver.application import DirectApplication
from nserver.rules import ALL_QTYPES
from nserver.transport import UDPv4Transport

from wonderwall.config import Config
from wonderwall.support.host_patterns import TrustedNames

log = logging.getLogger(__name__)


def _resolve_a(
    name: str,
    internal_network,
    fallback_ip: str,
    allowed_hosts=None,
    trusted: TrustedNames | None = None,
) -> str | int | None:
    """Return the IP for an A record: internal address if it falls in internal_network, else fallback_ip.

    If allowed_hosts is configured, only resolve hosts that match the allowed patterns.
    Returns None for non-allowed hosts.

    The system resolver is only consulted for allowed or trusted names, so queries for
    anything else cannot be forwarded to an outside nameserver (DNS exfiltration).
    """
    name = name.lower().rstrip(".")

    # Check if host is allowed (if allowed_hosts is configured)
    is_allowed = allowed_hosts is None or any(p.fullmatch(name) for p in allowed_hosts)

    # If no internal network is configured, return fallback for allowed hosts
    if internal_network is None:
        if is_allowed:
            log.debug("Host %s is allowed, returning fallback %s", name, fallback_ip)
            return fallback_ip
        else:
            log.debug("Host %s is not allowed, returning None", name)
            return None

    if not is_allowed and not (trusted and trusted.matches(name)):
        log.debug("Host %s is neither allowed nor trusted, not resolving", name)
        return None

    try:
        results = socket.getaddrinfo(name, None, socket.AF_INET)
        ips = [r[4][0] for r in results]
        log.debug("Resolved %s to %s", name, ips)
        for ip in ips:
            if ipaddress.ip_address(ip) in internal_network:
                log.debug(
                    "%s is in %s, returning internal IP %s", ip, internal_network, ip
                )
                return ip
    except socket.gaierror as e:
        log.debug("Failed to resolve %s: %s", name, e)
        # If DNS resolution fails and host is allowed, return fallback
        if is_allowed:
            log.debug(
                "Host %s is allowed, DNS resolution failed, returning fallback %s",
                name,
                fallback_ip,
            )
            return fallback_ip
        return None

    # No internal IPs found - check if host is allowed
    if is_allowed:
        log.debug(
            "Host %s is allowed, No resolved IPs in %s, returning fallback %s",
            name,
            internal_network,
            fallback_ip,
        )
        return fallback_ip
    else:
        log.debug(
            "Host %s is not allowed, No resolved IPs in %s, returning None",
            name,
            internal_network,
        )
        return None


def _make_catch_all_a(internal_network, fallback_ip, allowed_hosts=None, trusted=None):
    """Return a handler that resolves A queries, preferring internal IPs when configured.

    If allowed_hosts is configured, only resolves hosts that match the allowed patterns.
    Returns None for non-allowed hosts, resulting in empty NOERROR response.
    """

    def catch_all_a(query: Query):
        log.info("Got query for %s", query.name)
        ip = _resolve_a(
            query.name, internal_network, fallback_ip, allowed_hosts, trusted
        )
        if ip is None:
            log.info(
                "Not returning A record for %s (not allowed or resolution failed)",
                query.name,
            )
            return None
        return A(query.name, ip)

    return catch_all_a


def _catch_all_other(_: Query):
    """Return NOERROR with an empty answer for any non-A query type."""
    return  # NOERROR with empty answer — domain exists, record type unsupported


def run_dns_server(config: Config):
    """Start the UDP DNS server and block until it exits."""
    ns = NameServer("wonderwall")
    internal_network = config.internal_subnet
    if internal_network is None:
        log.info(
            "INTERNAL_SUBNET not configured, all DNS queries will resolve to DNS_A_RECORD_IP (%s)",
            config.dns_a_record_ip,
        )

    if config.allowed_hosts is not None:
        log.info(
            "ALLOWED_HOSTS configured, only resolving DNS queries for allowed hosts: %s",
            ", ".join(p.pattern for p in config.allowed_hosts),
        )

    if internal_network is not None:
        log.info(
            "System resolver only used for ALLOWED_HOSTS and TRUSTED_DNS_DOMAINS (%s)",
            ", ".join(
                ["<single-label>"] * config.trusted_dns_domains.single_label
                + [p.pattern for p in config.trusted_dns_domains.patterns]
            ),
        )

    ns.rule(re.compile(r".*"), ["A"])(
        _make_catch_all_a(
            internal_network,
            config.dns_a_record_ip,
            config.allowed_hosts,
            config.trusted_dns_domains,
        )
    )
    ns.rule(re.compile(r".*"), ALL_QTYPES)(_catch_all_other)

    app = DirectApplication(ns, UDPv4Transport("0.0.0.0", config.dns_port))
    log.info(
        "DNS server on :%d, resolving A queries to %s",
        config.dns_port,
        config.dns_a_record_ip,
    )
    app.run()
