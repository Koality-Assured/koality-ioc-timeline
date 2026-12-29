"""Slice 3 tests: plaso l2tcsv/TLN ingest, clock skew, merge sort, CSV safety, and I/O hardening."""

from __future__ import annotations

import csv
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ioc_timeline.cli import EXIT_NO_FINDINGS, EXIT_OK, EXIT_USAGE_ERROR, main
from ioc_timeline.envelope import normalize_rfc3339_utc, strict_json_loads
from ioc_timeline.macb import (
    L2TCSV_COLUMNS,
    MacbParseError,
    detect_macb_format,
    parse_l2tcsv_bytes,
    parse_tln_bytes,
)
from ioc_timeline.paths import (
    UnsafePathError,
    _assert_no_link_ancestors,
    atomic_write_text,
    check_output_collisions,
    safe_read_bytes,
    validate_output_path,
)
from ioc_timeline.records import extract_timestamp
from ioc_timeline.timeline import (
    TIMELINE_CSV_COLUMNS,
    TimelineError,
    compute_clock_skew_map,
    parse_offset_seconds_to_us,
    parse_skew_anchor_spec,
    sanitize_csv_cell,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures" / "timeline"
SKEW_LOG = FIXTURES / "skew_app.log"
SAMPLE_L2TCSV = FIXTURES / "sample.l2tcsv"
SAMPLE_TLN = FIXTURES / "sample.tln"


def _run_cli(
    argv: list[str],
    *,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stdin_bytes: bytes | None = None,
) -> tuple[int, str, str]:
    if stdin_bytes is not None:

        class _FakeStdin:
            def __init__(self, data: bytes) -> None:
                self.buffer = io.BytesIO(data)

            def read(self, n: int = -1) -> str:
                return self.buffer.read(n).decode("utf-8")

        monkeypatch.setattr("sys.stdin", _FakeStdin(stdin_bytes))
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_l2tcsv_parse_and_detect() -> None:
    raw = SAMPLE_L2TCSV.read_bytes()
    assert detect_macb_format(raw) == "l2tcsv"
    records = parse_l2tcsv_bytes(raw, "tests/fixtures/timeline/sample.l2tcsv")
    assert len(records) == 3
    assert records[0].macb == "M..."
    assert records[0].raw_timestamp == "12/28/2026 10:06:00 UTC"
    assert records[0].normalized_utc_timestamp == "2026-12-28T10:06:00Z"
    assert records[0].host == "workstation-01.example"
    assert records[0].inode == "4242"

    # Quoted comma preserved cleanly.
    assert (
        "verified hash d41d8cd98f00b204e9800998ecf8427e"
        in records[1].normalized_message
    )

    # Fixed numeric timezone converted to UTC while retaining raw verbatim.
    assert records[2].raw_timestamp == "12/28/2026 15:35:00 +05:30"
    assert records[2].normalized_utc_timestamp == "2026-12-28T10:05:00Z"


def test_l2tcsv_ambiguous_timezone_not_guessed() -> None:
    header = ",".join(L2TCSV_COLUMNS)
    row = "12/28/2026,10:00:00,EST,M...,FILE,OS:NTFS,Write,u,h,short,desc,2,/a,1,,f,"
    records = parse_l2tcsv_bytes(f"{header}\n{row}\n".encode("utf-8"), "ambig.csv")
    assert records[0].raw_timestamp == "12/28/2026 10:00:00 EST"
    assert records[0].normalized_utc_timestamp is None
    assert records[0].precision == "second"


def test_l2tcsv_hardening_rejections() -> None:
    header = ",".join(L2TCSV_COLUMNS)
    valid_row = (
        "12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,short,desc,2,/a,1,,f,"
    )

    # Wrong column count on header
    with pytest.raises(MacbParseError, match="expected 17"):
        parse_l2tcsv_bytes(b"a,b,c\n1,2,3\n", "bad.csv")

    # Wrong header names with 17 columns
    wrong_header = ",".join(["bad"] + list(L2TCSV_COLUMNS[1:]))
    with pytest.raises(MacbParseError, match="header"):
        parse_l2tcsv_bytes(f"{wrong_header}\n{valid_row}\n".encode("utf-8"), "bad.csv")

    # Wrong column count
    with pytest.raises(MacbParseError, match="expected 17"):
        parse_l2tcsv_bytes(f"{header}\n1,2,3\n".encode("utf-8"), "bad.csv")

    # NUL byte
    with pytest.raises(MacbParseError, match="NUL"):
        parse_l2tcsv_bytes(f"{header}\n{valid_row}\x00\n".encode("utf-8"), "bad.csv")

    # Bare CR
    with pytest.raises(MacbParseError, match="bare CR"):
        parse_l2tcsv_bytes(f"{header}\r{valid_row}\n".encode("utf-8"), "bad.csv")

    # Unicode BiDi override (Cf)
    with pytest.raises(MacbParseError, match="Cf"):
        parse_l2tcsv_bytes(
            f"{header}\n12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,short,\u202eevil,2,/a,1,,f,\n".encode(
                "utf-8"
            ),
            "bad.csv",
        )

    # Unicode U+2028 line separator
    with pytest.raises(MacbParseError, match="2028"):
        parse_l2tcsv_bytes(
            f"{header}\n12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,short,a\u2028b,2,/a,1,,f,\n".encode(
                "utf-8"
            ),
            "bad.csv",
        )

    # Field-size cap
    huge = "x" * 100
    with pytest.raises(MacbParseError, match="max size"):
        parse_l2tcsv_bytes(
            f"{header}\n12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,short,{huge},2,/a,1,,f,\n".encode(
                "utf-8"
            ),
            "bad.csv",
            max_field_size=50,
        )

    # Row-count cap
    with pytest.raises(MacbParseError, match="row count"):
        parse_l2tcsv_bytes(
            f"{header}\n{valid_row}\n{valid_row}\n".encode("utf-8"),
            "bad.csv",
            max_rows=1,
        )

    # Unclosed quote
    with pytest.raises(MacbParseError, match="unclosed"):
        parse_l2tcsv_bytes(
            f'{header}\n12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,short,"unclosed,2,/a,1,,f,\n'.encode(
                "utf-8"
            ),
            "bad.csv",
        )

    # Invalid MACB
    with pytest.raises(MacbParseError, match="MACB"):
        parse_l2tcsv_bytes(
            f"{header}\n12/28/2026,10:00:00,UTC,XXXX,FILE,OS:NTFS,Write,u,h,short,desc,2,/a,1,,f,\n".encode(
                "utf-8"
            ),
            "bad.csv",
        )


def test_tln_parse_detect_and_hardening() -> None:
    raw = SAMPLE_TLN.read_bytes()
    assert detect_macb_format(raw) == "tln"
    records = parse_tln_bytes(raw, "tests/fixtures/timeline/sample.tln")
    assert len(records) == 2
    assert records[0].raw_timestamp == "1798452090"
    assert records[0].normalized_utc_timestamp == "2026-12-28T10:01:30Z"
    assert records[0].plaso_source == "FILE"
    assert records[0].host == "fileserver-01.example"
    assert records[0].user == "svc-backup"
    assert records[1].normalized_utc_timestamp == "2026-12-28T10:03:00Z"

    # Negative valid epoch works cross-platform (including Windows!)
    neg = parse_tln_bytes(b"-60|FILE|h|u|pre-epoch\n", "neg.tln")
    assert neg[0].normalized_utc_timestamp == "1969-12-31T23:59:00Z"

    # 4300+ digit epoch does not raise unhandled ValueError/OverflowError
    huge_epoch = "9" * 5000
    with pytest.raises(MacbParseError, match="overflows"):
        parse_tln_bytes(f"{huge_epoch}|FILE|h|u|huge\n".encode("utf-8"), "bad.tln")

    # Wrong column count
    with pytest.raises(MacbParseError, match="expected 5"):
        parse_tln_bytes(b"1798452090|FILE|h|u\n", "bad.tln")

    # Non-ASCII digit rejected
    with pytest.raises(MacbParseError, match="epoch"):
        parse_tln_bytes("١٧٩٨٤٥٢٠٩٠|FILE|h|u|arabic\n".encode("utf-8"), "bad.tln")

    # Bare CR / NUL / Cf rejected
    with pytest.raises(MacbParseError, match="bare CR"):
        parse_tln_bytes(b"1798452090|FILE|h|u|bad\rfoo\n", "bad.tln")
    with pytest.raises(MacbParseError, match="NUL"):
        parse_tln_bytes(b"1798452090|FILE|h|u|bad\x00\n", "bad.tln")


def test_timestamp_astimezone_overflow_handled() -> None:
    # 0001-01-01T00:00:00+05:30 and 9999-12-31T23:59:59-08:00 overflow UTC datetime bounds.
    header = ",".join(L2TCSV_COLUMNS)
    row_low = "01/01/0001,00:00:00,+05:30,M...,FILE,OS,Write,u,h,s,low,2,/a,1,,f,"
    row_high = "12/31/9999,23:59:59,-08:00,M...,FILE,OS,Write,u,h,s,high,2,/a,1,,f,"
    recs = parse_l2tcsv_bytes(
        f"{header}\n{row_low}\n{row_high}\n".encode("utf-8"), "edge.csv"
    )
    assert recs[0].normalized_utc_timestamp is None
    assert recs[1].normalized_utc_timestamp is None

    # LogRecord extract_timestamp also must not crash.
    _, utc_low, _ = extract_timestamp("0001-01-01T00:00:00+05:30 low")
    _, utc_high, _ = extract_timestamp("9999-12-31T23:59:59-08:00 high")
    assert utc_low is None
    assert utc_high is None

    with pytest.raises(ValueError, match="overflows"):
        normalize_rfc3339_utc("0001-01-01T00:00:00+05:30")
    with pytest.raises(ValueError, match="overflows"):
        normalize_rfc3339_utc("9999-12-31T23:59:59-08:00")


def test_clock_skew_calculation_and_conflicts() -> None:
    a1 = parse_skew_anchor_spec("fs.csv=2026-12-28T10:06:00Z@2026-12-28T10:01:00Z")
    a2 = parse_skew_anchor_spec("fs.csv=2026-12-28T10:15:00Z@2026-12-28T10:10:00Z")
    a3 = parse_skew_anchor_spec("fs.csv=2026-12-28T10:25:10Z@2026-12-28T10:20:00Z")
    # Offsets: -300, -300, -310 -> median is -300
    skew_map = compute_clock_skew_map(["fs.csv", "app.log"], anchors=[a1, a2, a3])
    assert skew_map["fs.csv"].method == "anchor_median"
    assert skew_map["fs.csv"].offset_us == -300_000_000
    assert skew_map["app.log"].method == "none"
    assert skew_map["app.log"].offset_us == 0

    with pytest.raises(TimelineError, match="unknown source"):
        compute_clock_skew_map(["app.log"], explicit_offsets={"missing.log": 0})
    with pytest.raises(TimelineError, match="Conflicting"):
        compute_clock_skew_map(
            ["fs.csv"],
            explicit_offsets={"fs.csv": parse_offset_seconds_to_us("-300")},
            anchors=[a1],
        )


def test_timeline_cli_merge_skew_report_apply_and_determinism(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(REPO_ROOT)

    # 1) Report-only mode (default, without --apply-skew): offsets reported, raw retained,
    #    sort uses unadjusted UTC.
    r_jsonl = tmp_path / "report.jsonl"
    r_csv = tmp_path / "report.csv"
    r_meta = tmp_path / "report-meta.json"
    code, _, err = _run_cli(
        [
            "timeline",
            "tests/fixtures/timeline/skew_app.log",
            "--l2tcsv",
            "tests/fixtures/timeline/sample.l2tcsv",
            "--tln",
            "tests/fixtures/timeline/sample.tln",
            "--source-offset",
            "tests/fixtures/timeline/sample.l2tcsv=-300",
            "--timeline-jsonl",
            str(r_jsonl),
            "--timeline-csv",
            str(r_csv),
            "--metadata-out",
            str(r_meta),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_OK, err
    r_lines = [
        strict_json_loads(line)
        for line in r_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    meta = r_lines[0]
    events = r_lines[1:]
    assert meta["record_type"] == "metadata"
    assert meta["clock_skew"]["applied"] is False
    assert (
        meta["clock_skew"]["sources"]["tests/fixtures/timeline/sample.l2tcsv"][
            "offset_seconds"
        ]
        == "-300"
    )
    assert meta == strict_json_loads(r_meta.read_text(encoding="utf-8"))
    assert len(events) == 9  # 4 log + 3 l2tcsv + 2 tln

    # Unadjusted sort puts 10:05:00Z (l2tcsv +05:30 row) after 10:04:00Z (log row).
    sort_times_report = [ev["sort_timestamp"] for ev in events]
    assert sort_times_report == [
        "2026-12-28T10:00:00Z",
        "2026-12-28T10:01:30Z",
        "2026-12-28T10:02:00Z",
        "2026-12-28T10:02:00.5Z",  # .5Z sorts AFTER 00Z (no string-sort bug!)
        "2026-12-28T10:03:00Z",
        "2026-12-28T10:04:00Z",
        "2026-12-28T10:05:00Z",
        "2026-12-28T10:06:00Z",
        "2026-12-28T10:08:00Z",
    ]

    # 2) Applied skew mode (--apply-skew) with two runs for byte-identical determinism!
    run1_jsonl = tmp_path / "run1" / "timeline.jsonl"
    run1_csv = tmp_path / "run1" / "timeline.csv"
    run2_jsonl = tmp_path / "run2" / "timeline.jsonl"
    run2_csv = tmp_path / "run2" / "timeline.csv"
    common_args = [
        "timeline",
        "tests/fixtures/timeline/skew_app.log",
        "--l2tcsv",
        "tests/fixtures/timeline/sample.l2tcsv",
        "--tln",
        "tests/fixtures/timeline/sample.tln",
        "--skew-anchor",
        "tests/fixtures/timeline/sample.l2tcsv=2026-12-28T10:06:00Z@2026-12-28T10:01:00Z",
        "--apply-skew",
    ]
    c1, _, e1 = _run_cli(
        [
            *common_args,
            "--timeline-jsonl",
            str(run1_jsonl),
            "--timeline-csv",
            str(run1_csv),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    c2, _, e2 = _run_cli(
        [
            *common_args,
            "--timeline-jsonl",
            str(run2_jsonl),
            "--timeline-csv",
            str(run2_csv),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert c1 == EXIT_OK, e1
    assert c2 == EXIT_OK, e2
    assert run1_jsonl.read_bytes() == run2_jsonl.read_bytes()
    assert run1_csv.read_bytes() == run2_csv.read_bytes()
    assert b"\r" not in run1_jsonl.read_bytes()
    assert b"\r" not in run1_csv.read_bytes()

    a_lines = [
        strict_json_loads(line)
        for line in run1_jsonl.read_text(encoding="utf-8").splitlines()
    ]
    a_meta = a_lines[0]
    a_events = a_lines[1:]
    assert a_meta["clock_skew"]["applied"] is True
    assert (
        a_meta["clock_skew"]["sources"]["tests/fixtures/timeline/sample.l2tcsv"][
            "method"
        ]
        == "anchor_median"
    )
    assert (
        a_meta["clock_skew"]["sources"]["tests/fixtures/timeline/sample.l2tcsv"][
            "offset_seconds"
        ]
        == "-300"
    )

    # With -300s applied to sample.l2tcsv:
    # 10:05:00Z -> 10:00:00Z (tie with skew_app.log 10:00:00Z; sample.l2tcsv < skew_app.log!)
    # 10:06:00Z -> 10:01:00Z (moves before sample.tln 10:01:30Z!)
    # 10:08:00Z -> 10:03:00Z (tie with sample.tln 10:03:00Z; sample.l2tcsv < sample.tln!)
    assert [(ev["sort_timestamp"], ev["source_path"]) for ev in a_events] == [
        ("2026-12-28T10:00:00Z", "tests/fixtures/timeline/sample.l2tcsv"),
        ("2026-12-28T10:00:00Z", "tests/fixtures/timeline/skew_app.log"),
        ("2026-12-28T10:01:00Z", "tests/fixtures/timeline/sample.l2tcsv"),
        ("2026-12-28T10:01:30Z", "tests/fixtures/timeline/sample.tln"),
        ("2026-12-28T10:02:00Z", "tests/fixtures/timeline/skew_app.log"),
        ("2026-12-28T10:02:00.5Z", "tests/fixtures/timeline/skew_app.log"),
        ("2026-12-28T10:03:00Z", "tests/fixtures/timeline/sample.l2tcsv"),
        ("2026-12-28T10:03:00Z", "tests/fixtures/timeline/sample.tln"),
        ("2026-12-28T10:04:00Z", "tests/fixtures/timeline/skew_app.log"),
    ]

    # Raw timestamps ALWAYS preserved verbatim!
    first_fs = a_events[0]
    assert first_fs["raw_timestamp"] == "12/28/2026 15:35:00 +05:30"
    assert first_fs["normalized_utc_timestamp"] == "2026-12-28T10:05:00Z"
    assert first_fs["adjusted_utc_timestamp"] == "2026-12-28T10:00:00Z"
    assert first_fs["clock_skew_offset_seconds"] == "-300"

    # CSV verification: header exact, formula neutralized, numeric -300 preserved!
    reader = csv.DictReader(io.StringIO(run1_csv.read_text(encoding="utf-8")))
    assert tuple(reader.fieldnames or ()) == TIMELINE_CSV_COLUMNS
    rows = list(reader)
    assert len(rows) == 9
    assert rows[0]["clock_skew_offset_seconds"] == "-300"
    assert rows[0]["raw_timestamp"] == "12/28/2026 15:35:00 +05:30"
    # The '=CMD|...' line from skew_app.log is neutralized with leading single quote.
    assert rows[-1]["normalized_message"].startswith("'=CMD|")


def test_csv_formula_neutralization() -> None:
    for bad in ("=1+1", "+1", "-cmd", "@SUM(A1)", "\t=1", "\r=1", "  =cmd"):
        assert sanitize_csv_cell(bad).startswith("'")
    # Numeric fields round-trip cleanly without quoting negative/positive numbers.
    assert sanitize_csv_cell("-300", numeric=True) == "-300"
    assert sanitize_csv_cell("12.5", numeric=True) == "12.5"
    assert sanitize_csv_cell("0", numeric=True) == "0"
    # Non-numeric text passed with numeric=True is still neutralized!
    assert sanitize_csv_cell("-cmd", numeric=True) == "'-cmd"


def test_timeline_empty_input_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text(",".join(L2TCSV_COLUMNS) + "\n", encoding="utf-8")
    out_jsonl = tmp_path / "out.jsonl"
    out_csv = tmp_path / "out.csv"
    code, _, err = _run_cli(
        [
            "timeline",
            "--l2tcsv",
            str(empty_csv),
            "--timeline-jsonl",
            str(out_jsonl),
            "--timeline-csv",
            str(out_csv),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_NO_FINDINGS, err
    assert len(out_jsonl.read_text(encoding="utf-8").splitlines()) == 1  # metadata row
    assert len(out_csv.read_text(encoding="utf-8").splitlines()) == 1  # header row


def test_timeline_stdout_utf8_lf_under_cp1252() -> None:
    payload = "1798452090|FILE|host.example|user|日本語 🔍\n".encode("utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, "-m", "ioc_timeline.cli", "timeline", "-"],
        input=payload,
        env=env,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r" not in proc.stdout
    lines = [strict_json_loads(ln) for ln in proc.stdout.decode("utf-8").splitlines()]
    assert lines[0]["record_type"] == "metadata"
    assert lines[1]["source_format"] == "tln"
    assert "日本語 🔍" in lines[1]["normalized_message"]


def test_path_hardening_and_atomic_write(tmp_path: Path) -> None:
    # Trailing separator rejected
    with pytest.raises(UnsafePathError, match="separator"):
        validate_output_path("out.csv/")
    # Reserved DOS device names rejected
    for bad in ("NUL", "con.csv", "dir/COM1.txt", "lpt9 .log"):
        with pytest.raises(UnsafePathError, match="DOS device"):
            validate_output_path(bad)
    # Windows rooted-without-drive rejected on nt
    if os.name == "nt":
        with pytest.raises(UnsafePathError, match="drive letter"):
            validate_output_path(r"\Windows\temp.csv")
        with pytest.raises(UnsafePathError, match="alternate data stream"):
            validate_output_path(r"out.csv:stream")

    # Output collision detection
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_bytes(b"hello\n")
    with pytest.raises(UnsafePathError, match="collision"):
        check_output_collisions([("--out-a", a), ("--out-b", a)])
    with pytest.raises(UnsafePathError, match="overwrite input"):
        check_output_collisions([("--out-a", a)], input_paths=[a])
    check_output_collisions([("--out-b", b)], input_paths=[a])

    # Safe read + atomic write round-trip
    assert safe_read_bytes(a) == b"hello\n"
    with pytest.raises(ValueError, match="maximum file size"):
        safe_read_bytes(a, max_bytes=3)
    atomic_write_text(b, "world\n", base_dir=tmp_path)
    assert b.read_bytes() == b"world\n"


def test_non_collapsed_and_normpath_junction_prefix_check(tmp_path: Path) -> None:
    base = tmp_path / "ws"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    (outside / "secret.log").write_text("x\n", encoding="utf-8")

    junc = base / "junc"
    try:
        junc.symlink_to(outside, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            pytest.skip("symlinks unavailable")
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc), str(outside)],
            check=True,
            capture_output=True,
        )

    # Case 1: junc/../outside (caught by non-collapsed walk)
    with pytest.raises(UnsafePathError):
        _assert_no_link_ancestors(
            base / "junc" / ".." / "outside",
            label="Test path",
            stop_at=base,
            raw="junc/../outside",
        )
    # Case 2: no_such_dir/../junc/secret.log (caught by normpath-collapsed walk)
    with pytest.raises(UnsafePathError):
        _assert_no_link_ancestors(
            base / "no_such_dir" / ".." / "junc" / "secret.log",
            label="Test path",
            stop_at=base,
            raw="no_such_dir/../junc/secret.log",
        )


def test_timeline_cli_invalid_inputs_return_exit_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # No inputs at all
    code, _, _ = _run_cli(["timeline"], monkeypatch=monkeypatch, capsys=capsys)
    assert code == EXIT_USAGE_ERROR

    # Multiple stdout outputs
    code, _, _ = _run_cli(
        ["timeline", "-", "--timeline-jsonl", "-", "--timeline-csv", "-"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"1798452090|FILE|h|u|ok\n",
    )
    assert code == EXIT_USAGE_ERROR

    # Bad offset syntax / overflow offset
    code, _, _ = _run_cli(
        ["timeline", "-", "--source-offset", "stdin=notanumber"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"1798452090|FILE|h|u|ok\n",
    )
    assert code == EXIT_USAGE_ERROR

    # Applying huge offset to year 0001 overflows UTC datetime -> exit 1, not traceback!
    code, _, _ = _run_cli(
        [
            "timeline",
            "-",
            "--format",
            "raw",
            "--source-offset",
            "stdin=-3600",
            "--apply-skew",
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"0001-01-01T00:00:00Z edge event\n",
    )
    assert code == EXIT_USAGE_ERROR

    # Duplicate output target rejected
    out = tmp_path / "same.out"
    code, _, _ = _run_cli(
        [
            "timeline",
            "-",
            "--timeline-jsonl",
            str(out),
            "--timeline-csv",
            str(out),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"1798452090|FILE|h|u|ok\n",
    )
    assert code == EXIT_USAGE_ERROR


def test_r1_windows_trailing_dot_space_and_extended_dos_names(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Extended DOS device names rejected cross-platform.
    for bad in (
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "conin$.txt",
        "COM\u00b9",
        "LPT\u00b3.log",
    ):
        with pytest.raises(UnsafePathError, match="DOS device"):
            validate_output_path(bad)

    if os.name == "nt":
        for bad in ("out.txt.", "sp.txt ", "sub./ok.txt", "sub /ok.txt"):
            with pytest.raises(UnsafePathError, match="trailing space or dot"):
                validate_output_path(bad)

        code, _, _ = _run_cli(
            [
                "timeline",
                "-",
                "--timeline-jsonl",
                str(tmp_path / "out.txt"),
                "--timeline-csv",
                str(tmp_path / "out.txt") + ".",
            ],
            monkeypatch=monkeypatch,
            capsys=capsys,
            stdin_bytes=b"1798452090|FILE|h|u|ok\n",
        )
        assert code == EXIT_USAGE_ERROR

        code_sp, _, _ = _run_cli(
            [
                "timeline",
                "-",
                "--timeline-jsonl",
                str(tmp_path / "sp.txt"),
                "--timeline-csv",
                str(tmp_path / "sp.txt") + " ",
            ],
            monkeypatch=monkeypatch,
            capsys=capsys,
            stdin_bytes=b"1798452090|FILE|h|u|ok\n",
        )
        assert code_sp == EXIT_USAGE_ERROR


def test_r1_auto_tln_tightened_and_pipe_in_description() -> None:
    # Generic 5-column pipe-delimited logs MUST NOT auto-detect as TLN.
    assert detect_macb_format(b"200|GET|/api/v1|192.0.2.1|ok\n") is None
    assert detect_macb_format(b"1798452090|FILE|h|u|ok\nplain log line\n") is None
    assert detect_macb_format(b"1798452090|FILE|h|u|msg|with|pipes\n") == "tln"

    # Explicit TLN parsing preserves '|' inside description and still accepts negative epochs.
    recs = parse_tln_bytes(b"1798452090|FILE|host.example|user|a|b|c\n", "pipe.tln")
    assert len(recs) == 1
    assert recs[0].normalized_message == "a|b|c"

    with pytest.raises(MacbParseError, match="expected 5"):
        parse_tln_bytes(b"1798452090|FILE|host.example|only_four\n", "short.tln")


def test_r1_l2tcsv_quoted_multiline_free_text_and_strict_non_free_text() -> None:
    header = ",".join(L2TCSV_COLUMNS)
    row_ok = (
        '12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,h,"s1\ns2",'
        '"line1\nline2",2,/a,1,"note1\nnote2",f,"extra1\nextra2"'
    )
    recs = parse_l2tcsv_bytes(f"{header}\n{row_ok}\n".encode("utf-8"), "multi.csv")
    assert len(recs) == 1
    assert recs[0].normalized_message == "line1 line2"
    assert recs[0].notes == "note1 note2"

    # Non-free-text column (e.g. host) still rejects LF.
    row_bad = (
        '12/28/2026,10:00:00,UTC,M...,FILE,OS:NTFS,Write,u,"bad\nhost",'
        "short,desc,2,/a,1,,f,"
    )
    with pytest.raises(MacbParseError, match="U\\+000A"):
        parse_l2tcsv_bytes(f"{header}\n{row_bad}\n".encode("utf-8"), "bad_host.csv")


def test_r1_csv_unicode_ws_and_newline_formula_neutralization() -> None:
    for bad in ("\n=1+1", "\u00a0=1+1", "\u2003=1+1", "\u2002+cmd", "\r\n@SUM(A1)"):
        assert sanitize_csv_cell(bad).startswith("'")


def test_r1_report_only_skew_overflow_emits_none(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, err = _run_cli(
        [
            "timeline",
            "-",
            "--format",
            "raw",
            "--source-offset",
            "stdin=-3600",
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"0001-01-01T00:00:00Z edge event\n",
    )
    assert code == EXIT_OK, err
    lines = [strict_json_loads(ln) for ln in out.splitlines()]
    assert lines[0]["clock_skew"]["applied"] is False
    assert lines[1]["raw_timestamp"] == "0001-01-01T00:00:00Z"
    assert lines[1]["normalized_utc_timestamp"] == "0001-01-01T00:00:00Z"
    assert lines[1]["adjusted_utc_timestamp"] is None
