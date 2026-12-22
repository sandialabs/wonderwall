"""Hostname validation for client-supplied SNI and Host values."""

import ipaddress
import re

_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_MAX_HOSTNAME_LEN = 253
_DEFAULT_HTTP_PORT = 80

REASON_HOSTNAME = "hostname"
REASON_PORT = "port"
REASON_IPV6 = "IPv6 literal (not supported)"


def is_valid_hostname(name: str) -> bool:
    """Return True if name is a syntactically valid DNS hostname (or IPv4 literal).

    Allows ASCII letters, digits, '-' and '_' in labels of 1-63 characters, with an
    optional trailing dot. Control characters, whitespace and non-ASCII are rejected.
    """
    name = name.removesuffix(".")
    if not name or len(name) > _MAX_HOSTNAME_LEN:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))


class HostHeaderError(ValueError):
    """A Host header value could not be parsed; ``reason`` names the failing part."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _is_ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True


def parse_host_header(value: str) -> tuple[str, int]:
    """Parse an HTTP Host value into (hostname, port); the port defaults to 80.

    Raises HostHeaderError with reason REASON_IPV6 for IPv6 literals (bracketed, with
    or without a port, or bare), which the gateway does not proxy; REASON_PORT for a
    port that is not ASCII digits in 1-65535; and REASON_HOSTNAME for anything else
    that is not a valid hostname (see ``is_valid_hostname``).
    """
    if value.startswith("["):
        end = value.find("]")
        if end != -1 and _is_ipv6(value[1:end]):
            raise HostHeaderError(REASON_IPV6)
        raise HostHeaderError(REASON_HOSTNAME)
    if value.count(":") > 1:
        raise HostHeaderError(REASON_IPV6 if _is_ipv6(value) else REASON_HOSTNAME)

    hostname, sep, port_text = value.partition(":")
    if not is_valid_hostname(hostname):
        raise HostHeaderError(REASON_HOSTNAME)
    port = _DEFAULT_HTTP_PORT
    if sep:
        if not (port_text.isascii() and port_text.isdigit()):
            raise HostHeaderError(REASON_PORT)
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise HostHeaderError(REASON_PORT)
    return hostname, port
