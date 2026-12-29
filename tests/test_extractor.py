"""Unit tests for deterministic core IOC extraction and false-positive guards."""

from __future__ import annotations

import pytest

from ioc_timeline.extractor import extract_iocs_from_record
from ioc_timeline.records import parse_stream_bytes


def _extract(line: str) -> list[tuple[str, str]]:
    parsed = parse_stream_bytes(line.encode("utf-8"), "test.log")
    line_no, record = parsed[0]
    return [(m.ioc_type, m.value) for m in extract_iocs_from_record(record, line_no)]


def test_extracts_valid_ipv4_and_rejects_invalid_and_versions() -> None:
    assert _extract("src=192.0.2.1 dst=198.51.100.254:443 [203.0.113.0]") == [
        ("ipv4", "192.0.2.1"),
        ("ipv4", "198.51.100.254"),
        ("ipv4", "203.0.113.0"),
    ]
    assert _extract("999.1.2.3 256.0.0.1 192.0.2.256 01.02.03.04") == []
    assert _extract("v1.2.3.4 1.2.3.4.5 192.0.2.1a foo192.0.2.1") == []


def test_extracts_valid_ipv6_normalizes_and_avoids_double_report() -> None:
    assert _extract("addr=[2001:0db8:0000:0000:0000:0000:0000:0001]:443") == [
        ("ipv6", "2001:db8::1")
    ]
    assert _extract("src:2001:db8::10") == [("ipv6", "2001:db8::10")]
    assert _extract("ipv6:2001:db8::20") == [("ipv6", "2001:db8::20")]
    assert _extract("host:2001:db8::30.") == [("ipv6", "2001:db8::30")]
    assert _extract("loopback=::1") == [("ipv6", "::1")]
    assert _extract("mapped=::ffff:203.0.113.7") == [("ipv6", "::ffff:203.0.113.7")]
    assert _extract("hexmapped=::ffff:cb00:7107") == [("ipv6", "::ffff:203.0.113.7")]
    assert _extract("z2001:db8::1 z200:db8::1 2001:db8::1g") == []
    assert _extract("2001:db8::1café café2001:db8::1 badkey:2001:db8::1") == []
    assert _extract("time=10:15:30 mac=00:11:22:33:44:55 scope=std::vector") == []


def test_extracts_domains_and_rejects_versions_and_file_extensions() -> None:
    assert _extract("host=Beacon.Example.COM https://c2-node.sub.example/path") == [
        ("domain", "beacon.example.com"),
        ("url", "https://c2-node.sub.example/path"),
    ]
    parsed = parse_stream_bytes(
        b"host=Beacon.Example.COM https://c2-node.sub.example/path", "test.log"
    )
    line_no, record = parsed[0]
    domain_only = [
        (m.ioc_type, m.value)
        for m in extract_iocs_from_record(
            record, line_no, enabled_types=frozenset({"domain"})
        )
    ]
    assert domain_only == [
        ("domain", "beacon.example.com"),
        ("domain", "c2-node.sub.example"),
    ]
    assert _extract("see alerts.example.org.") == [("domain", "alerts.example.org")]
    assert (
        _extract("v1.2.3 release 2.0.1 /var/log/error.log config.yaml app.json") == []
    )
    assert _extract("-bad.example.com bad-.example.com a..example.com") == []
    assert _extract("foo_bar.example.com") == []


def test_extracts_md5_sha1_sha256_lowercase_and_rejects_wrong_lengths() -> None:
    md5 = "D41D8CD98F00B204E9800998ECF8427E"
    sha1 = "DA39A3EE5E6B4B0D3255BFEF95601890AFD80709"
    sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
    assert _extract(f"md5={md5} sha1={sha1} sha256={sha256}") == [
        ("md5", md5.lower()),
        ("sha1", sha1.lower()),
        ("sha256", sha256.lower()),
    ]
    # Wrong length (31, 33, 65) or non-hex suffix
    assert _extract(f"{md5[:-1]} {md5}a {sha256}0 {md5}z") == []


def test_utf8_multibyte_prefix_yields_exact_byte_offset() -> None:
    line = "note=café host=alerts.example.org"
    parsed = parse_stream_bytes(line.encode("utf-8"), "utf8.log")
    line_no, record = parsed[0]
    matches = extract_iocs_from_record(record, line_no)
    assert len(matches) == 1
    match = matches[0]
    assert match.value == "alerts.example.org"
    expected_byte_offset = len("note=café host=".encode("utf-8"))
    expected_char_col = len("note=café host=") + 1
    assert match.byte_offset == expected_byte_offset
    assert match.start_column == expected_char_col


@pytest.mark.parametrize("bad_line", ["a" * 500 + ".", "1." * 200, ":" * 300])
def test_linear_time_on_pathological_inputs(bad_line: str) -> None:
    assert _extract(bad_line) == []


def test_invalid_utf8_bytes_do_not_shift_ioc_byte_offsets() -> None:
    raw = b"\xff\xfe src=192.0.2.10 host=alerts.example.org\n"
    parsed = parse_stream_bytes(raw, "bad-utf8.log")
    line_no, record = parsed[0]
    matches = extract_iocs_from_record(record, line_no)
    by_type = {m.ioc_type: m for m in matches}
    assert by_type["ipv4"].byte_offset == raw.index(b"192.0.2.10")
    assert by_type["domain"].byte_offset == raw.index(b"alerts.example.org")

    # Truncated 2-byte UTF-8 sequence followed by valid indicator
    raw_trunc = b"\xe2\x82 src=198.51.100.25\n"
    line_no2, record2 = parse_stream_bytes(raw_trunc, "trunc.log")[0]
    matches2 = extract_iocs_from_record(record2, line_no2)
    assert len(matches2) == 1
    assert matches2[0].byte_offset == raw_trunc.index(b"198.51.100.25")
