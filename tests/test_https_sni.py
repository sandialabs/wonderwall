"""Tests for SNI extraction in the wonderwall TLS proxy (extract_sni).

Each test documents:
  - Pre-conditions: the state that must hold before the test runs.
  - Steps: the actions the test performs.
  - Expected results: what must be true afterwards.

and marks the Arrange / Act / Assert sections with comments.
"""

from tests.helpers import build_client_hello
from wonderwall.https_proxy import (
    extract_sni,
)

# ─────────────────────────────────────────────
# extract_sni
# ─────────────────────────────────────────────


class TestExtractSni:
    def test_returns_sni_hostname(self):
        """extract_sni returns the hostname from a valid ClientHello.

        Pre-conditions:
            - A well-formed ClientHello with SNI "example.com".
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is "example.com".
        """
        # Arrange
        hello = build_client_hello("example.com")

        # Act
        result = extract_sni(hello)

        # Assert
        assert result == "example.com"

    def test_returns_subdomain(self):
        """extract_sni returns a multi-label subdomain unchanged.

        Pre-conditions:
            - A ClientHello with SNI "api.internal.company.com".
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is "api.internal.company.com".
        """
        # Arrange
        hello = build_client_hello("api.internal.company.com")

        # Act
        result = extract_sni(hello)

        # Assert
        assert result == "api.internal.company.com"

    def test_returns_long_hostname(self):
        """extract_sni handles a long (but valid) hostname.

        Pre-conditions:
            - A ClientHello whose SNI is four 50-char labels plus
              ".example.com".
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result equals the full hostname.
        """
        # Arrange
        hostname = ".".join(["a" * 50] * 4) + ".example.com"
        hello = build_client_hello(hostname)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result == hostname

    def test_returns_hostname_at_max_length(self):
        """extract_sni accepts a hostname of exactly 253 characters.

        Pre-conditions:
            - A ClientHello whose SNI is 253 characters long (the DNS maximum).
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result equals the 253-character hostname.
        """
        # Arrange
        hostname = ".".join(["a" * 63] * 3 + ["a" * 61])
        assert len(hostname) == 253
        hello = build_client_hello(hostname)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result == hostname

    def test_returns_none_for_hostname_over_max_length(self):
        """extract_sni rejects a hostname longer than 253 characters.

        Pre-conditions:
            - A ClientHello whose SNI is 254 characters long.
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        hostname = ".".join(["a" * 63] * 3 + ["a" * 62])
        assert len(hostname) == 254
        hello = build_client_hello(hostname)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result is None

    def test_returns_none_for_empty_bytes(self):
        """extract_sni returns None for empty input.

        Pre-conditions:
            - Input is b"".
        Steps:
            1. Call extract_sni(b"").
        Expected results:
            - The result is None.
        """
        # Arrange: nothing to set up.

        # Act
        result = extract_sni(b"")

        # Assert
        assert result is None

    def test_returns_none_for_short_data(self):
        """extract_sni returns None when data is shorter than a TLS header.

        Pre-conditions:
            - Input is only three bytes (b"\\x16\\x03\\x01").
        Steps:
            1. Call extract_sni on the short input.
        Expected results:
            - The result is None.
        """
        # Arrange
        data = b"\x16\x03\x01"

        # Act
        result = extract_sni(data)

        # Assert
        assert result is None

    def test_returns_none_if_not_tls_record(self):
        """extract_sni rejects data whose record type is not a handshake.

        Pre-conditions:
            - A valid ClientHello whose first byte is changed to 0x17
              (application data instead of handshake 0x16).
        Steps:
            1. Call extract_sni on the modified bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        data = build_client_hello("example.com")
        modified = b"\x17" + data[1:]  # content type != 0x16

        # Act
        result = extract_sni(modified)

        # Assert
        assert result is None

    def test_returns_none_if_not_client_hello(self):
        """extract_sni rejects a handshake message that is not a ClientHello.

        Pre-conditions:
            - A valid ClientHello whose handshake type byte (byte 5) is
              changed to ServerHello (0x02).
        Steps:
            1. Call extract_sni on the modified bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        data = build_client_hello("example.com")
        # Byte 5 is the handshake type; flip it to ServerHello (0x02)
        modified = data[:5] + b"\x02" + data[6:]

        # Act
        result = extract_sni(modified)

        # Assert
        assert result is None

    def test_returns_none_when_no_extensions(self):
        """extract_sni returns None for a ClientHello with no extensions block.

        Pre-conditions:
            - A ClientHello built with sni=None and with_extensions=False.
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        hello = build_client_hello(sni=None, with_extensions=False)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result is None

    def test_returns_none_when_extensions_present_but_no_sni(self):
        """extract_sni returns None when the extensions list has no SNI.

        Pre-conditions:
            - A ClientHello built with sni=None and with_extensions=True
              (an empty extensions list).
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        # Empty extensions list — no SNI extension
        hello = build_client_hello(sni=None, with_extensions=True)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result is None

    def test_returns_none_for_all_zeros(self):
        """extract_sni returns None for 100 zero bytes.

        Pre-conditions:
            - Input is b"\\x00" * 100.
        Steps:
            1. Call extract_sni on the input.
        Expected results:
            - The result is None.
        """
        # Arrange
        data = b"\x00" * 100

        # Act
        result = extract_sni(data)

        # Assert
        assert result is None

    def test_returns_none_for_random_garbage(self):
        """extract_sni returns None for 200 0xff bytes.

        Pre-conditions:
            - Input is b"\\xff" * 200.
        Steps:
            1. Call extract_sni on the input.
        Expected results:
            - The result is None.
        """
        # Arrange
        data = b"\xff" * 200

        # Act
        result = extract_sni(data)

        # Assert
        assert result is None

    def test_returns_none_for_sni_with_control_characters(self):
        """extract_sni rejects an SNI containing CR/LF (log-forging attempt).

        Pre-conditions:
            - A ClientHello whose SNI is "evil.com" followed by CRLF and a
              forged log line.
        Steps:
            1. Call extract_sni on the ClientHello bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        sni = "evil.com\r\n2026-10-16 00:00:00,000 INFO wonderwall: [deadbeef] ('10.0.0.9', 1) -> good.com"
        hello = build_client_hello(sni)

        # Act
        result = extract_sni(hello)

        # Assert
        assert result is None

    def test_returns_none_for_non_ascii_sni(self):
        """extract_sni rejects an SNI containing a non-ASCII byte.

        Pre-conditions:
            - A ClientHello for "exampl3.com" in which one character of the
              name is overwritten with the non-ASCII byte 0xE9.
        Steps:
            1. Call extract_sni on the modified bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        hello = bytearray(build_client_hello("exampl3.com"))
        hello[hello.index(b"exampl3.com") + 6] = 0xE9

        # Act
        result = extract_sni(bytes(hello))

        # Assert
        assert result is None

    def test_returns_none_for_invalid_hostname_shapes(self):
        """extract_sni rejects structurally invalid hostnames.

        Pre-conditions:
            - ClientHellos for each of: a 64-char label, an empty label
              ("foo..com"), a leading dot, an embedded space, and an
              escape-sequence prefix.
        Steps:
            1. Call extract_sni on each ClientHello.
        Expected results:
            - Every result is None.
        """
        # Arrange
        bad_names = [
            "a" * 64 + ".com",
            "foo..com",
            ".foo.com",
            "foo bar.com",
            "\x1b[31mred.com",
        ]

        # Act
        results = {bad: extract_sni(build_client_hello(bad)) for bad in bad_names}

        # Assert
        for bad, result in results.items():
            assert result is None, bad

    def test_returns_none_when_name_truncated(self):
        """extract_sni returns None when the data ends inside the server name.

        Pre-conditions:
            - A ClientHello for "legit-server.example.community", truncated
              1 byte and 10 bytes before the end of the name.
        Steps:
            1. Call extract_sni on each truncated buffer.
        Expected results:
            - Both results are None (no partial name is returned).
        """
        # Arrange
        name = "legit-server.example.community"
        hello = build_client_hello(name)
        end = hello.index(name.encode()) + len(name)

        # Act
        result_minus_one = extract_sni(hello[: end - 1])
        result_minus_ten = extract_sni(hello[: end - 10])

        # Assert
        assert result_minus_one is None
        assert result_minus_ten is None

    def test_returns_name_when_cut_exactly_after_name(self):
        """extract_sni succeeds when data ends exactly after the server name.

        Pre-conditions:
            - A ClientHello for "legit-server.example.community", truncated
              exactly at the end of the name.
        Steps:
            1. Call extract_sni on the truncated buffer.
        Expected results:
            - The result is the full name.
        """
        # Arrange
        name = "legit-server.example.community"
        hello = build_client_hello(name)
        end = hello.index(name.encode()) + len(name)

        # Act
        result = extract_sni(hello[:end])

        # Assert
        assert result == name

    def test_returns_none_when_name_len_exceeds_extension(self):
        """extract_sni rejects a name length larger than its extension.

        Pre-conditions:
            - A ClientHello for "foo.example.com" padded with 20 trailing
              zero bytes, with the 2-byte name length inflated by 10.
        Steps:
            1. Call extract_sni on the modified bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        name = "foo.example.com"
        hello = bytearray(build_client_hello(name))
        # Append trailing bytes so the data is long enough, then inflate name_len
        hello += b"\x00" * 20
        idx = hello.index(name.encode()) - 2
        hello[idx : idx + 2] = (len(name) + 10).to_bytes(2, "big")

        # Act
        result = extract_sni(bytes(hello))

        # Assert
        assert result is None

    def test_returns_none_for_non_host_name_type(self):
        """extract_sni rejects an SNI entry whose name type is not host_name.

        Pre-conditions:
            - A ClientHello for "example.com" whose name type byte is set to
              0x01 instead of 0x00 (host_name).
        Steps:
            1. Call extract_sni on the modified bytes.
        Expected results:
            - The result is None.
        """
        # Arrange
        name = "example.com"
        hello = bytearray(build_client_hello(name))
        hello[hello.index(name.encode()) - 3] = 0x01

        # Act
        result = extract_sni(bytes(hello))

        # Assert
        assert result is None

    def test_invalid_sni_is_logged_escaped_on_one_line(self, caplog):
        """A rejected SNI is logged without raw newlines.

        Pre-conditions:
            - A ClientHello whose SNI is "evil.com\\r\\nFORGED".
            - caplog captures WARNING-level records.
        Steps:
            1. Call extract_sni on the ClientHello while capturing logs.
        Expected results:
            - At least one record is captured.
            - No record message contains "\\n" or "\\r".
            - The (escaped) text "FORGED" still appears in the log output.
        """
        # Arrange
        hello = build_client_hello("evil.com\r\nFORGED")

        # Act
        with caplog.at_level("WARNING"):
            extract_sni(hello)

        # Assert
        assert caplog.records
        for record in caplog.records:
            msg = record.getMessage()
            assert "\n" not in msg and "\r" not in msg
        assert "FORGED" in caplog.text
