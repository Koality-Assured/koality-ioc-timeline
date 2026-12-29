"""CLI, golden-file determinism, Envelope v0 conformance, and path-safety tests."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

import pytest

from ioc_timeline.cli import EXIT_NO_FINDINGS, EXIT_OK, EXIT_USAGE_ERROR, main
from ioc_timeline.envelope import strict_json_loads, validate_envelope

FIXTURES = Path(__file__).parent / "fixtures"
SYNTHETIC_LOG = FIXTURES / "synthetic.log"
CLEAN_LOG = FIXTURES / "clean.log"
GOLDEN_DIR = FIXTURES / "golden"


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

            def read(self) -> str:
                return stdin_bytes.decode("utf-8")

        monkeypatch.setattr("sys.stdin", _FakeStdin(stdin_bytes))
    code = main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_file_mode_golden_and_byte_identical_reruns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    rel_input = "tests/fixtures/synthetic.log"

    rec1 = tmp_path / "run1" / "records.jsonl"
    fnd1 = tmp_path / "run1" / "findings.jsonl"
    env1 = tmp_path / "run1" / "envelope.json"
    code1, _, err1 = _run_cli(
        [
            "extract",
            rel_input,
            "--records-out",
            str(rec1),
            "--findings-out",
            str(fnd1),
            "--envelope-out",
            str(env1),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code1 == EXIT_OK, err1

    rec2 = tmp_path / "run2" / "records.jsonl"
    fnd2 = tmp_path / "run2" / "findings.jsonl"
    env2 = tmp_path / "run2" / "envelope.json"
    code2, _, err2 = _run_cli(
        [
            "extract",
            rel_input,
            "--records-out",
            str(rec2),
            "--findings-out",
            str(fnd2),
            "--envelope-out",
            str(env2),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code2 == EXIT_OK, err2
    assert code1 == code2

    assert rec1.read_bytes() == rec2.read_bytes()
    assert fnd1.read_bytes() == fnd2.read_bytes()
    assert env1.read_bytes() == env2.read_bytes()

    envelope = strict_json_loads(env1.read_text(encoding="utf-8"))
    assert validate_envelope(envelope) == []
    assert envelope["envelope_version"] == "0"
    assert len(envelope["findings"]) == 10

    for finding in envelope["findings"]:
        assert "ext_ioc_type" in finding
        assert "ext_ioc_value" in finding
        assert isinstance(finding["ext_ioc_byte_offset"], int)
        assert isinstance(finding["ext_ioc_line_byte_offset"], int)
        assert isinstance(finding["ext_ioc_context"], str)
        assert finding["ext_ioc_dedup_count"] == 1

    assert envelope["pack"] == {"name": "default-ioc-v1", "version": "1.0.0"}
    assert envelope["ext_ioc_pack_id"] == "default-ioc-v1"
    assert envelope["ext_ioc_pack_version"] == "1.0.0"
    assert envelope["ext_ioc_pack_schema_version"] == "1"
    assert len(envelope["ext_ioc_pack_sha256"]) == 64

    expected_types_values = sorted(
        (f["ext_ioc_type"], f["ext_ioc_value"]) for f in envelope["findings"]
    )
    assert expected_types_values == [
        ("domain", "alerts.example.org"),
        ("domain", "beacon.example.com"),
        ("ipv4", "192.0.2.10"),
        ("ipv4", "198.51.100.25"),
        ("ipv6", "2001:db8::1"),
        ("ipv6", "::ffff:203.0.113.7"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
        ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        ("url", "https://c2-node.sub.example/api"),
    ]


def test_golden_files_match_exact_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    rec = tmp_path / "records.jsonl"
    fnd = tmp_path / "findings.jsonl"
    env = tmp_path / "envelope.json"
    code, _, err = _run_cli(
        [
            "extract",
            "tests/fixtures/synthetic.log",
            "--format",
            "raw",
            "--records-out",
            str(rec),
            "--findings-out",
            str(fnd),
            "--envelope-out",
            str(env),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_OK, err
    assert rec.read_bytes() == (GOLDEN_DIR / "records.jsonl").read_bytes()
    assert fnd.read_bytes() == (GOLDEN_DIR / "findings.jsonl").read_bytes()
    assert env.read_bytes() == (GOLDEN_DIR / "envelope.json").read_bytes()


def test_stdin_mode_and_default_envelope_stdout(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    raw = SYNTHETIC_LOG.read_bytes()
    code, out, err = _run_cli(
        ["extract", "-"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=raw,
    )
    assert code == EXIT_OK, err
    envelope: dict[str, Any] = strict_json_loads(out)
    assert validate_envelope(envelope) == []
    assert all(f["location"]["path"] == "stdin" for f in envelope["findings"])
    assert len(envelope["findings"]) == 10


def test_clean_log_returns_exit_code_2_and_writes_empty_outputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rec = tmp_path / "records.jsonl"
    fnd = tmp_path / "findings.jsonl"
    env = tmp_path / "envelope.json"
    code, _, err = _run_cli(
        [
            "extract",
            str(CLEAN_LOG),
            "--records-out",
            str(rec),
            "--findings-out",
            str(fnd),
            "--envelope-out",
            str(env),
        ],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_NO_FINDINGS, err
    assert len(rec.read_text(encoding="utf-8").splitlines()) == 3
    assert fnd.read_text(encoding="utf-8") == ""
    envelope = json.loads(env.read_text(encoding="utf-8"))
    assert envelope["findings"] == []
    assert validate_envelope(envelope) == []


def test_ingested_at_flag_and_invalid_timestamp_exit_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, out, err = _run_cli(
        ["extract", "-", "--ingested-at", "2026-12-28T07:00:00-05:00"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"src=192.0.2.9\n",
    )
    assert code == EXIT_OK, err
    envelope = json.loads(out)
    assert (
        envelope["findings"][0]["timestamps"]["ingested_at"] == "2026-12-28T12:00:00Z"
    )

    code_bad, _, err_bad = _run_cli(
        ["extract", "-", "--ingested-at", "not-a-timestamp"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"src=192.0.2.9\n",
    )
    assert code_bad == EXIT_USAGE_ERROR
    assert "ingested-at" in err_bad


def test_path_traversal_and_unc_rejected(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for bad_input in ("../secret.log", r"\\server\share\file.log", "foo\x00bar.log"):
        code, _, _ = _run_cli(
            ["extract", bad_input],
            monkeypatch=monkeypatch,
            capsys=capsys,
        )
        assert code == EXIT_USAGE_ERROR

    for bad_output in ("../out.json", r"\\server\share\out.json", "out%00.json"):
        code, _, _ = _run_cli(
            ["extract", "-", "--envelope-out", bad_output],
            monkeypatch=monkeypatch,
            capsys=capsys,
            stdin_bytes=b"src=192.0.2.9\n",
        )
        assert code == EXIT_USAGE_ERROR


def test_validate_subcommand(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _, err = _run_cli(
        ["validate", str(GOLDEN_DIR / "envelope.json")],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_OK, err

    bad = tmp_path / "bad.json"
    bad.write_text('{"envelope_version": "0"}\n', encoding="utf-8")
    code_bad, _, _ = _run_cli(
        ["validate", str(bad)],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code_bad == EXIT_USAGE_ERROR


def test_multiple_stdout_outputs_rejected(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, _, err = _run_cli(
        ["extract", "-", "--records-out", "-", "--envelope-out", "-"],
        monkeypatch=monkeypatch,
        capsys=capsys,
        stdin_bytes=b"src=192.0.2.9\n",
    )
    assert code == EXIT_USAGE_ERROR
    assert "stdout" in err


def test_glob_input_and_unmatched_glob(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(Path(__file__).resolve().parents[1])
    env_out = tmp_path / "glob-envelope.json"
    code, _, err = _run_cli(
        ["extract", "tests/fixtures/*.log", "--envelope-out", str(env_out)],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code == EXIT_OK, err
    envelope = strict_json_loads(env_out.read_text(encoding="utf-8"))
    assert validate_envelope(envelope) == []
    assert len(envelope["findings"]) == 36
    assert {f["location"]["path"] for f in envelope["findings"]} == {
        "tests/fixtures/synthetic.log",
        "tests/fixtures/mixed_unparsed.log",
        "tests/fixtures/url_ua.log",
    }

    code_none, _, _ = _run_cli(
        ["extract", "tests/fixtures/*.nonexistent"],
        monkeypatch=monkeypatch,
        capsys=capsys,
    )
    assert code_none == EXIT_USAGE_ERROR
