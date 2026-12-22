"""Tests for hostname validation (wonderwall/hostname.py)."""

import pytest

from wonderwall.support.hostname import (
    REASON_HOSTNAME,
    REASON_IPV6,
    REASON_PORT,
    HostHeaderError,
    is_valid_hostname,
    parse_host_header,
)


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


@pytest.mark.parametrize(
    "value, expected",
    [
        ("example.com", ("example.com", 80)),
        ("example.com:8080", ("example.com", 8080)),
        ("1.2.3.4:81", ("1.2.3.4", 81)),
        ("example.com:65535", ("example.com", 65535)),
    ],
)
def test_parse_host_header_valid(value, expected):
    """Valid Host values are split into hostname and port (default 80).

    Pre-conditions:
        - None.
    Steps:
        1. Parse the parametrized Host value.
    Expected results:
        - The (hostname, port) tuple matches the expected value.
    """
    # Arrange / Act
    result = parse_host_header(value)

    # Assert
    assert result == expected


@pytest.mark.parametrize(
    "value, reason",
    [
        ("[fd00::5]:8080", REASON_IPV6),
        ("[::1]:8080", REASON_IPV6),
        ("[::1]", REASON_IPV6),
        ("[::1]junk", REASON_IPV6),
        ("::1", REASON_IPV6),
        ("fd00::5", REASON_IPV6),
        ("[fd00", REASON_HOSTNAME),
        ("[", REASON_HOSTNAME),
        ("[nope]:80", REASON_HOSTNAME),
        ("a::b::c", REASON_HOSTNAME),
        ("", REASON_HOSTNAME),
        ("a b", REASON_HOSTNAME),
        (":80", REASON_HOSTNAME),
        ("example.com:", REASON_PORT),
        ("example.com:0", REASON_PORT),
        ("example.com:99999", REASON_PORT),
        ("example.com:8o", REASON_PORT),
        ("example.com:٨٠", REASON_PORT),  # non-ASCII digits
    ],
)
def test_parse_host_header_invalid(value, reason):
    """Invalid Host values raise HostHeaderError naming the failing part.

    Pre-conditions:
        - None.
    Steps:
        1. Parse the parametrized Host value.
    Expected results:
        - HostHeaderError is raised with the expected reason.
    """
    # Arrange / Act
    with pytest.raises(HostHeaderError) as excinfo:
        parse_host_header(value)

    # Assert
    assert excinfo.value.reason == reason
