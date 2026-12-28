"""Unit tests for canonical LogRecord parsing and timestamp normalization."""

from __future__ import annotations

from ioc_timeline.records import (
    extract_timestamp,
    normalize_message,
    parse_stream_bytes,
)


def test_extract_timestamp_utc_and_offset() -> None:
    raw, utc, prec = extract_timestamp("2026-12-28T10:15:30Z event")
    assert (raw, utc, prec) == (
        "2026-12-28T10:15:30Z",
        "2026-12-28T10:15:30Z",
        "second",
    )

    raw, utc, prec = extract_timestamp("2026-12-28T10:15:31.250-05:00 event")
    assert raw == "2026-12-28T10:15:31.250-05:00"
    assert utc == "2026-12-28T15:15:31.25Z"
    assert prec == "millisecond"

    raw, utc, prec = extract_timestamp("2026-12-28T10:15:31.123400Z event")
    assert utc == "2026-12-28T10:15:31.1234Z"
    assert prec == "microsecond"


def test_extract_timestamp_naive_does_not_guess_utc() -> None:
    raw, utc, prec = extract_timestamp("2026-12-28 10:16:00 local event")
    assert raw == "2026-12-28 10:16:00"
    assert utc is None
    assert prec == "second"


def test_extract_timestamp_invalid_calendar_date_skipped() -> None:
    raw, utc, prec = extract_timestamp("2026-13-45T99:99:99Z bad timestamp")
    assert (raw, utc, prec) == (None, None, "none")


def test_parse_stream_bytes_tracks_exact_offsets_with_crlf_and_utf8() -> None:
    data = b"first line\r\ncaf\xc3\xa9 second\nthird\n"
    parsed = parse_stream_bytes(data, "sample.log")
    assert len(parsed) == 3
    assert parsed[0][0] == 1
    assert parsed[0][1].byte_offset == 0
    assert parsed[0][1].raw_line == "first line"
    assert parsed[1][0] == 2
    assert parsed[1][1].byte_offset == len(b"first line\r\n")
    assert parsed[1][1].raw_line == "café second"
    assert parsed[2][0] == 3
    assert parsed[2][1].byte_offset == len(b"first line\r\ncaf\xc3\xa9 second\n")
    assert parsed[2][1].raw_line == "third"


def test_normalize_message_strips_controls_and_collapses_whitespace() -> None:
    assert normalize_message("  hello\t\tworld\x07\x1b  ! ") == "hello world !"
