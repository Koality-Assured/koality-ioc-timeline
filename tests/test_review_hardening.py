"""Regression tests for PR #1 review hardening (stdout UTF-8/LF, path escapes, strict JSON/schema)."""

from __future__ import annotations

import copy
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ioc_timeline.envelope import (
    normalize_rfc3339_utc,
    strict_json_loads,
    validate_envelope,
)
from ioc_timeline.paths import (
    UnsafePathError,
    expand_inputs,
    normalize_source_path,
    validate_output_path,
)

GOLDEN_ENVELOPE = Path(__file__).parent / "fixtures" / "golden" / "envelope.json"


def _create_dir_link(link_path: Path, target_path: Path) -> None:
    """Create a symlink, or an unprivileged NTFS junction on Windows."""
    try:
        link_path.symlink_to(target_path, target_is_directory=True)
    except OSError:
        if os.name != "nt":
            raise
        subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
            check=True,
            capture_output=True,
        )


def test_stdout_and_validate_stdin_utf8_lf_under_cp1252() -> None:
    payload = "2026-12-28T10:00:00Z msg=日本語 🔍 src=192.0.2.42\n".encode("utf-8")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, "-m", "ioc_timeline.cli", "extract", "-"],
        input=payload,
        env=env,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    assert b"\r" not in proc.stdout
    decoded = proc.stdout.decode("utf-8")
    envelope = strict_json_loads(decoded)
    assert validate_envelope(envelope) == []
    assert envelope["findings"][0]["ext_ioc_value"] == "192.0.2.42"

    # Also verify `validate -` reads UTF-8 bytes cleanly under cp1252.
    val_proc = subprocess.run(
        [sys.executable, "-m", "ioc_timeline.cli", "validate", "-"],
        input=proc.stdout,
        env=env,
        capture_output=True,
        check=False,
    )
    assert val_proc.returncode == 0, val_proc.stderr.decode("utf-8", errors="replace")


def test_symlink_or_junction_escape_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "workspace"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    secret = outside / "secret.log"
    secret.write_text("src=192.0.2.99\n", encoding="utf-8")

    link = base / "escape"
    _create_dir_link(link, outside)
    monkeypatch.chdir(base)

    with pytest.raises(UnsafePathError):
        expand_inputs(["escape/secret.log"], base_dir=base)
    with pytest.raises(UnsafePathError):
        expand_inputs(["escape/*.log"], base_dir=base)
    with pytest.raises(UnsafePathError):
        validate_output_path("escape/out.json", base_dir=base)
    with pytest.raises(UnsafePathError):
        normalize_source_path("escape/secret.log", base_dir=base)


def test_strict_json_loads_rejects_nonfinite_duplicates_and_surrogates() -> None:
    with pytest.raises(ValueError, match="Non-finite"):
        strict_json_loads('{"x": 1e999}')
    with pytest.raises(ValueError, match="Non-standard"):
        strict_json_loads('{"x": NaN}')
    with pytest.raises(ValueError, match="Duplicate"):
        strict_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="surrogate"):
        strict_json_loads('{"a": "\\uD800"}')
    with pytest.raises(ValueError, match="surrogate"):
        strict_json_loads('{"\\uDFFF": 1}')


def test_normalize_rfc3339_utc_rejects_whitespace_and_newlines() -> None:
    assert normalize_rfc3339_utc("2026-12-28T10:00:00Z") == "2026-12-28T10:00:00Z"
    for bad in (
        " 2026-12-28T10:00:00Z",
        "2026-12-28T10:00:00Z ",
        "2026-12-28T10:00:00Z\n",
        "2026-12-28T10:00:00Z\r",
        "2026-12-28T10:00:00+0000",
    ):
        with pytest.raises(ValueError):
            normalize_rfc3339_utc(bad)


def test_validate_envelope_rejects_trailing_newlines_via_strict_anchors() -> None:
    base = strict_json_loads(GOLDEN_ENVELOPE.read_text(encoding="utf-8"))

    bad_id = copy.deepcopy(base)
    bad_id["findings"][0]["finding_id"] += "\n"
    assert validate_envelope(bad_id)

    bad_ev = copy.deepcopy(base)
    bad_ev["findings"][0]["evidence_hash"] += "\n"
    assert validate_envelope(bad_ev)

    bad_ts = copy.deepcopy(base)
    bad_ts["findings"][0]["timestamps"]["ingested_at"] += "\n"
    assert validate_envelope(bad_ts)

    bad_top_ext = copy.deepcopy(base)
    bad_top_ext["ext_ioc_note\n"] = "x"
    assert validate_envelope(bad_top_ext)

    bad_finding_ext = copy.deepcopy(base)
    bad_finding_ext["findings"][0]["ext_ioc_note\n"] = "x"
    assert validate_envelope(bad_finding_ext)
