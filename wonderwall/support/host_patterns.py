"""Wildcard host patterns shared by ALLOWED_HOSTS (HTTP, TLS) and DNS."""

import re

SINGLE_LABEL = "<single-label>"
DEFAULT_TRUSTED_DNS_DOMAINS = f"{SINGLE_LABEL},*.internal"


def _escape_with_single_wildcards(s: str) -> str:
    """Escape s for regex, replacing * with [^.]* (matches within one label only)."""
    return r"[^.]*".join(re.escape(part) for part in s.split("*"))


def wildcard_to_regex(pattern: str) -> re.Pattern:
    """Convert a wildcard host pattern to a compiled regex for fullmatch.

    '*.foo.com' (leading *.) matches any number of subdomain levels.
    'pre*.foo.com' (* within a label) matches only within that single label (no dots).
    """
    if pattern.startswith("*."):
        regex = r".+\." + _escape_with_single_wildcards(pattern[2:])
    else:
        regex = _escape_with_single_wildcards(pattern)
    return re.compile(regex)


def parse_allowed_hosts(raw: str | None) -> list[re.Pattern] | None:
    """Parse ALLOWED_HOSTS into compiled wildcard patterns, or None to allow all."""
    if not raw:
        return None
    return [wildcard_to_regex(p.strip()) for p in raw.split(",") if p.strip()]


class TrustedNames:
    """Names the system resolver may be asked about even when not in ALLOWED_HOSTS."""

    def __init__(self, single_label: bool, patterns: list[re.Pattern]):
        self.single_label = single_label
        self.patterns = patterns

    @classmethod
    def parse(cls, raw: str | None) -> "TrustedNames":
        """Parse TRUSTED_DNS_DOMAINS. Unset uses the defaults; empty trusts nothing."""
        if raw is None:
            raw = DEFAULT_TRUSTED_DNS_DOMAINS
        tokens = [t.strip().lower() for t in raw.split(",") if t.strip()]
        return cls(
            SINGLE_LABEL in tokens,
            [wildcard_to_regex(t) for t in tokens if t != SINGLE_LABEL],
        )

    def matches(self, name: str) -> bool:
        if self.single_label and "." not in name:
            return True
        return any(p.fullmatch(name) for p in self.patterns)
