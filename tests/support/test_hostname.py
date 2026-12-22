"""Tests for hostname validation (wonderwall/hostname.py)."""

import pytest

from wonderwall.support.hostname import is_valid_hostname


def _name_of_length(n: int) -> str:
    """Build a valid-looking hostname of exactly n characters (labels <= 63)."""
    labels = []
    remaining = n
    while remaining > 0:
        label_len = min(63, remaining)
        labels.append("a" * label_len)
        remaining -= label_len + 1  # +1 for the joining dot
    name = ".".join(labels)
    assert len(name) == n
    return name


@pytest.mark.parametrize(
    "name",
    [
        _name_of_length(253),
        _name_of_length(253) + ".",  # trailing root dot is not counted
        "example.com",
        "a",
        "api.internal.company.com",
        "example.com.",
        "my_host.local",
        "127.0.0.1",
        "a-b.c",
        "a" * 63 + ".com",
    ],
)
def test_valid(name):
    assert is_valid_hostname(name)


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "foo..com",
        ".foo.com",
        "-foo.com",
        "foo-.com",
        "a" * 64 + ".com",
        "a." * 130 + "com",
        _name_of_length(254),
        _name_of_length(254) + ".",
        "foo bar.com",
        "evil.com\r\nx",
        "evil.com\n",
        "\x1b[31m.com",
        "exämple.com",
        "foo.com:80",
        "@evil.com",
    ],
)
def test_invalid(name):
    assert not is_valid_hostname(name)
