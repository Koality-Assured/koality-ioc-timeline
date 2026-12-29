"""Tests for Slice 2 multi-format log parsers, auto-detection, and CLI --format."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from ioc_timeline.cli import EXIT_NO_FINDINGS, EXIT_OK, EXIT_USAGE_ERROR, main
from ioc_timeline.envelope import strict_json_loads, validate_envelope
from ioc_timeline.parsers import (
    MAX_JSON_DEPTH,
    parse_cef,
    parse_jsonl,
    parse_leef,
    parse_line,
    parse_logfmt,
    parse_syslog_rfc3164,
    parse_syslog_rfc5424,
)

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE_JSONL = FIXTURES / "sample.jsonl"
SAMPLE_LOGFMT = FIXTURES / "sample.logfmt"
SAMPLE_SYSLOG = FIXTURES / "sample.syslog"
SAMPLE_CEF = FIXTURES / "sample.cef"
SAMPLE_LEEF = FIXTURES / "sample.leef"
MIXED_UNPARSED = FIXTURES / "mixed_unparsed.log"
SYNTHETIC_LOG = FIXTURES / "synthetic.log"


def _run_extract(
    tmp_path: Path,
    fixture: Path,
    *,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    extra_args: list[str] | None = None,
) -> tuple[int, list[dict[str, Any]], dict[str, Any], str, Path, Path]:
    rec_path = tmp_path / "records.jsonl"
    env_path = tmp_path / "envelope.json"
    argv = [
        "extract",
        str(fixture),
        "--records-out",
        str(rec_path),
        "--envelope-out",
        str(env_path),
    ]
    if extra_args:
        argv.extend(extra_args)
    code = main(argv)
    captured = capsys.readouterr()
    records = [
        strict_json_loads(line)
        for line in rec_path.read_text(encoding="utf-8").splitlines()
    ]
    envelope = strict_json_loads(env_path.read_text(encoding="utf-8"))
    return code, records, envelope, captured.err, rec_path, env_path


def _assert_offsets_match_raw_bytes(fixture: Path, envelope: dict[str, Any]) -> None:
    raw = fixture.read_bytes()
    for finding in envelope["findings"]:
        offset = finding["ext_ioc_byte_offset"]
        line_offset = finding["ext_ioc_line_byte_offset"]
        assert 0 <= line_offset <= offset < len(raw)
        snippet = raw[offset : offset + len(finding["ext_ioc_value"]) + 16].decode(
            "utf-8", errors="replace"
        )
        # Canonicalized IPv6/domain casing may differ from raw line, so compare lowered
        # for domains/hashes and verify raw line slice contains the indicator line start.
        if finding["ext_ioc_type"] in ("ipv4", "md5", "sha1", "sha256", "domain"):
            assert snippet.lower().startswith(finding["ext_ioc_value"])


def test_jsonl_fixture_auto_detect_and_strict_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, records, envelope, err, _, _ = _run_extract(
        tmp_path, SAMPLE_JSONL, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code == EXIT_OK
    assert err == ""
    assert validate_envelope(envelope) == []
    assert [r["source_format"] for r in records] == ["jsonl"] * 4

    # timestamp, ts, time (naive), @timestamp
    assert records[0]["normalized_utc_timestamp"] == "2026-12-28T10:15:30Z"
    assert (
        records[0]["normalized_message"] == "outbound connection to Beacon.Example.COM"
    )
    assert records[1]["normalized_utc_timestamp"] == "2026-12-28T15:15:31.25Z"
    assert records[1]["precision"] == "millisecond"
    assert records[1]["normalized_message"] == "dns query for alerts.example.org"
    assert records[2]["raw_timestamp"] == "2026-12-28 10:16:00"
    assert records[2]["normalized_utc_timestamp"] is None
    # No msg/message key -> canonical compact sorted JSON
    assert records[2]["normalized_message"].startswith('{"md5":')
    assert records[3]["normalized_utc_timestamp"] == "2026-12-28T10:17:00Z"

    _assert_offsets_match_raw_bytes(SAMPLE_JSONL, envelope)
    extracted = {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in envelope["findings"]}
    assert ("ipv4", "192.0.2.10") in extracted
    assert ("ipv4", "198.51.100.25") in extracted
    assert ("ipv6", "2001:db8::1") in extracted
    assert ("domain", "beacon.example.com") in extracted
    assert ("domain", "alerts.example.org") in extracted
    assert ("domain", "c2-node.sub.example") in extracted
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in extracted
    assert (
        "sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ) in extracted


def test_jsonl_rejects_malformed_constants_duplicates_surrogates_and_deep_nesting() -> (
    None
):
    deep = ("[" * (MAX_JSON_DEPTH + 5)) + "1" + ("]" * (MAX_JSON_DEPTH + 5))
    deep_obj = '{"a":' * (MAX_JSON_DEPTH + 5) + "1" + "}" * (MAX_JSON_DEPTH + 5)
    for bad in (
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        '{"x": 1e999}',
        '{"a": 1, "a": 2}',
        '{"msg": "\\uD800"}',
        '{"\\uDFFF": "x"}',
        deep,
        deep_obj,
        "[1, 2, 3]",
        "{not json}",
    ):
        assert parse_jsonl(bad) is None
        parsed = parse_line(bad, format_name="jsonl")
        assert parsed.source_format == "unparsed"

    # Deep brace runs inside a string value must NOT trigger nesting limit.
    safe_string = json.dumps({"msg": "{" * (MAX_JSON_DEPTH + 20)})
    parsed_safe = parse_jsonl(safe_string)
    assert parsed_safe is not None
    assert parsed_safe.source_format == "jsonl"


def test_logfmt_fixture_and_edge_cases(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, records, envelope, err, _, _ = _run_extract(
        tmp_path, SAMPLE_LOGFMT, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code == EXIT_OK
    assert err == ""
    assert validate_envelope(envelope) == []
    assert [r["source_format"] for r in records] == ["logfmt"] * 4

    assert records[0]["normalized_utc_timestamp"] == "2026-12-28T10:15:30Z"
    assert records[0]["normalized_message"] == "outbound beacon to beacon.example.com"
    assert records[1]["normalized_utc_timestamp"] == "2026-12-28T15:15:31.5Z"
    assert records[1]["precision"] == "millisecond"
    assert (
        records[1]["normalized_message"]
        == 'quoted "inner" path=C:\\temp\\a src=198.51.100.25'
    )
    assert records[2]["raw_timestamp"] == "2026-12-28 10:16:00"
    assert records[2]["normalized_utc_timestamp"] is None
    assert records[2]["normalized_message"] == "hash check failed"
    assert records[3]["raw_timestamp"] is None

    _assert_offsets_match_raw_bytes(SAMPLE_LOGFMT, envelope)
    extracted = {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in envelope["findings"]}
    assert ("ipv4", "192.0.2.10") in extracted
    assert ("ipv4", "198.51.100.25") in extracted
    assert ("ipv6", "2001:db8::2") in extracted
    assert ("domain", "beacon.example.com") in extracted
    assert ("domain", "alerts.example.org") in extracted
    assert ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709") in extracted

    # Unclosed quote and trailing garbage after closing quote fail cleanly.
    assert parse_logfmt('level=info msg="unclosed') is None
    assert parse_logfmt('level=info msg="ok"junk') is None
    assert parse_logfmt("just plain words", strict_auto=True) is None


def test_syslog_fixture_rfc5424_and_rfc3164_no_invented_year(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, records, envelope, err, _, _ = _run_extract(
        tmp_path, SAMPLE_SYSLOG, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code == EXIT_OK
    assert err == ""
    assert validate_envelope(envelope) == []
    assert [r["source_format"] for r in records] == [
        "syslog_rfc5424",
        "syslog_rfc5424",
        "syslog_rfc3164",
        "syslog_rfc3164",
    ]

    # RFC 5424 with timezone and BOM stripped from normalized_message
    assert records[0]["normalized_utc_timestamp"] == "2026-12-28T10:15:30Z"
    assert records[0]["normalized_message"] == "blocked beacon to beacon.example.com"
    assert not records[0]["normalized_message"].startswith("\ufeff")
    # RFC 5424 NILVALUE timestamp
    assert records[1]["raw_timestamp"] is None
    assert records[1]["normalized_utc_timestamp"] is None
    assert records[1]["precision"] == "none"
    # RFC 3164 MUST NOT invent a year
    assert records[2]["raw_timestamp"] == "Dec 28 10:16:00"
    assert records[2]["normalized_utc_timestamp"] is None
    assert records[2]["precision"] == "second"
    assert records[2]["normalized_message"] == "Failed login from 198.51.100.25"
    assert records[3]["raw_timestamp"] == "Dec  5 09:05:01"
    assert records[3]["normalized_utc_timestamp"] is None
    assert records[3]["precision"] == "second"
    assert (
        records[3]["normalized_message"] == "denied 2001:db8::1 host alerts.example.org"
    )

    _assert_offsets_match_raw_bytes(SAMPLE_SYSLOG, envelope)
    # Invalid PRI / invalid calendar date rejected cleanly.
    assert parse_syslog_rfc5424("<999>1 2026-12-28T10:00:00Z h a - - - hi") is None
    assert parse_syslog_rfc3164("<134>Feb 30 10:00:00 h tag: hi") is None


def test_cef_fixture_with_escaped_pipes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, records, envelope, err, _, _ = _run_extract(
        tmp_path, SAMPLE_CEF, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code == EXIT_OK
    assert err == ""
    assert validate_envelope(envelope) == []
    assert [r["source_format"] for r in records] == ["cef"] * 3

    assert records[0]["normalized_message"] == "Outbound C2 beacon detected"
    assert records[1]["normalized_utc_timestamp"] == "2026-12-28T10:15:30Z"
    assert records[1]["normalized_message"] == "Blocked hash=empty"
    assert records[2]["raw_timestamp"] == "Dec 28 10:16:00"
    assert records[2]["normalized_utc_timestamp"] is None
    assert records[2]["precision"] == "second"

    _assert_offsets_match_raw_bytes(SAMPLE_CEF, envelope)
    assert parse_cef("CEF:0|too|few|pipes") is None


def test_leef_fixture_v1_and_v2_delimiters(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, records, envelope, err, _, _ = _run_extract(
        tmp_path, SAMPLE_LEEF, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code == EXIT_OK
    assert err == ""
    assert validate_envelope(envelope) == []
    assert [r["source_format"] for r in records] == ["leef"] * 4

    assert records[0]["normalized_utc_timestamp"] == "2026-12-28T10:15:30Z"
    assert records[0]["normalized_message"] == "LEEF 1.0 alert"
    assert records[1]["normalized_message"] == "custom caret delimiter"
    assert records[2]["normalized_message"] == "hex pipe delimiter"
    assert records[3]["normalized_message"] == "default tab delimiter"

    _assert_offsets_match_raw_bytes(SAMPLE_LEEF, envelope)
    extracted = {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in envelope["findings"]}
    assert ("ipv4", "192.0.2.10") in extracted
    assert ("ipv4", "203.0.113.7") in extracted
    assert ("ipv6", "2001:db8::1") in extracted
    assert ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709") in extracted
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in extracted
    assert parse_leef("LEEF:2.0|only|three") is None


def test_mixed_unparsed_passthrough_exit_0_and_stderr_warning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    run1 = tmp_path / "run1"
    run2 = tmp_path / "run2"
    code1, records1, envelope1, err1, rec1_path, env1_path = _run_extract(
        run1, MIXED_UNPARSED, monkeypatch=monkeypatch, capsys=capsys
    )
    code2, _, _, err2, rec2_path, env2_path = _run_extract(
        run2, MIXED_UNPARSED, monkeypatch=monkeypatch, capsys=capsys
    )
    assert code1 == EXIT_OK
    assert code2 == EXIT_OK
    assert err1 == err2
    assert "4 of 10 line(s) unparsed" in err1
    assert rec1_path.read_bytes() == rec2_path.read_bytes()
    assert env1_path.read_bytes() == env2_path.read_bytes()
    assert validate_envelope(envelope1) == []

    assert [r["source_format"] for r in records1] == [
        "jsonl",
        "logfmt",
        "syslog_rfc5424",
        "syslog_rfc3164",
        "cef",
        "leef",
        "unparsed",
        "unparsed",
        "unparsed",
        "unparsed",
    ]
    # IOCs inside unparsed lines MUST still be extracted.
    extracted = {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in envelope1["findings"]}
    assert ("ipv4", "192.0.2.99") in extracted
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") in extracted
    _assert_offsets_match_raw_bytes(MIXED_UNPARSED, envelope1)


def test_explicit_format_flags_and_no_findings_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Explicit --format jsonl tags non-JSON lines as unparsed and emits warning.
    code, records, _, err, _, _ = _run_extract(
        tmp_path / "forced_jsonl",
        SAMPLE_LOGFMT,
        monkeypatch=monkeypatch,
        capsys=capsys,
        extra_args=["--format", "jsonl"],
    )
    assert code == EXIT_OK
    assert all(r["source_format"] == "unparsed" for r in records)
    assert "4 of 4 line(s) unparsed" in err

    # Explicit --format raw skips auto-detection and emits no unparsed warning.
    code_raw, records_raw, _, err_raw, _, _ = _run_extract(
        tmp_path / "forced_raw",
        SAMPLE_JSONL,
        monkeypatch=monkeypatch,
        capsys=capsys,
        extra_args=["--format", "raw"],
    )
    assert code_raw == EXIT_OK
    assert err_raw == ""
    assert all(r["source_format"] == "raw" for r in records_raw)

    # Explicit --format syslog parses both RFC 5424 and RFC 3164.
    code_sys, records_sys, _, err_sys, _, _ = _run_extract(
        tmp_path / "forced_syslog",
        SAMPLE_SYSLOG,
        monkeypatch=monkeypatch,
        capsys=capsys,
        extra_args=["--format", "syslog"],
    )
    assert code_sys == EXIT_OK
    assert err_sys == ""
    assert [r["source_format"] for r in records_sys] == [
        "syslog_rfc5424",
        "syslog_rfc5424",
        "syslog_rfc3164",
        "syslog_rfc3164",
    ]

    # Unparseable line with zero IOCs returns exit code 2.
    unparsed_clean = tmp_path / "unparsed_clean.log"
    unparsed_clean.write_text("just a benign unparseable line\n", encoding="utf-8")
    code_clean, records_clean, env_clean, err_clean, _, _ = _run_extract(
        tmp_path / "clean_out",
        unparsed_clean,
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code_clean == EXIT_NO_FINDINGS
    assert records_clean[0]["source_format"] == "unparsed"
    assert env_clean["findings"] == []
    assert "1 of 1 line(s) unparsed" in err_clean

    # Invalid --format value returns exit code 1.
    bad_code = main(["extract", str(SAMPLE_JSONL), "--format", "xml"])
    assert bad_code == EXIT_USAGE_ERROR


def test_auto_mode_preserves_slice0_findings_for_synthetic_log(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    rel = Path("tests/fixtures/synthetic.log")
    code_auto, _, _, _, _, env_auto = _run_extract(
        tmp_path / "auto", rel, monkeypatch=monkeypatch, capsys=capsys
    )
    code_raw, _, _, _, _, env_raw = _run_extract(
        tmp_path / "raw",
        rel,
        monkeypatch=monkeypatch,
        capsys=capsys,
        extra_args=["--format", "raw"],
    )
    assert code_auto == EXIT_OK
    assert code_raw == EXIT_OK
    assert env_auto.read_bytes() == env_raw.read_bytes()
