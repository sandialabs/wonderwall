"""Hostname validation for client-supplied SNI and Host values."""

import re

_LABEL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")
_MAX_HOSTNAME_LEN = 253


def is_valid_hostname(name: str) -> bool:
    """Return True if name is a syntactically valid DNS hostname (or IPv4 literal).

    Allows ASCII letters, digits, '-' and '_' in labels of 1-63 characters, with an
    optional trailing dot. Control characters, whitespace and non-ASCII are rejected.
    """
    name = name.removesuffix(".")
    if not name or len(name) > _MAX_HOSTNAME_LEN:
        return False
    return all(_LABEL.fullmatch(label) for label in name.split("."))
