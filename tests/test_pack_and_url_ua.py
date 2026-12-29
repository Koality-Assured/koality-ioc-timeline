"""Tests for Slice 1: TOML rule packs, engine_compat, URL/UA extraction, context, and dedup."""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ioc_timeline.cli import EXIT_NO_FINDINGS, EXIT_OK, EXIT_USAGE_ERROR, main
from ioc_timeline.envelope import strict_json_loads, validate_envelope
from ioc_timeline.extractor import extract_iocs_from_record
from ioc_timeline.pack import (
    MAX_PACK_BYTES,
    MAX_TOML_DEPTH,
    SUPPORTED_IOC_TYPES,
    RulePackError,
    is_engine_compatible,
    load_default_rule_pack,
    load_rule_pack,
    parse_engine_compat,
    parse_semver,
)
from ioc_timeline.paths import UnsafePathError
from ioc_timeline.records import parse_stream_bytes

FIXTURES = Path(__file__).parent / "fixtures"
URL_UA_LOG = FIXTURES / "url_ua.log"
SYNTHETIC_LOG = FIXTURES / "synthetic.log"
DEFAULT_PACK_PATH = (
    Path(__file__).resolve().parents[1] / "rules" / "pack-v1" / "pack.toml"
)


def _write_pack(
    path: Path,
    *,
    pack_id: str = "custom-pack",
    version: str = "1.2.3",
    schema_version: str = "1",
    engine_compat: str = ">=0.1.0,<0.2.0",
    description: str = "Custom test rule pack",
    enabled: dict[str, bool] | None = None,
    span_chars: int = 32,
    exclusions: dict[str, list[str]] | None = None,
) -> Path:
    flags = {ioc_type: True for ioc_type in SUPPORTED_IOC_TYPES}
    if enabled:
        flags.update(enabled)
    excl = {
        "values": [],
        "domains": [],
        "ips": [],
        "hashes": [],
        "urls": [],
        "url_prefixes": [],
        "user_agents": [],
        "user_agent_prefixes": [],
    }
    if exclusions:
        excl.update(exclusions)

    def _toml_list(items: list[str]) -> str:
        inner = ", ".join(f'"{item}"' for item in items)
        return f"[{inner}]"

    lines = [
        f'schema_version = "{schema_version}"',
        f'id = "{pack_id}"',
        f'version = "{version}"',
        f'description = "{description}"',
        f'engine_compat = "{engine_compat}"',
        "",
        "[enabled_types]",
        *[f"{k} = {'true' if v else 'false'}" for k, v in flags.items()],
        "",
        "[context]",
        f"span_chars = {span_chars}",
        "",
        "[exclusions]",
        *[f"{k} = {_toml_list(v)}" for k, v in excl.items()],
        "",
    ]
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path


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


def _extract_line(line: str, **kwargs: Any) -> list[tuple[str, str]]:
    line_no, record = parse_stream_bytes(line.encode("utf-8"), "test.log")[0]
    return [
        (m.ioc_type, m.value)
        for m in extract_iocs_from_record(record, line_no, **kwargs)
    ]


def test_default_rule_pack_loads_and_matches_file_sha256() -> None:
    pack = load_default_rule_pack()
    expected_sha = hashlib.sha256(DEFAULT_PACK_PATH.read_bytes()).hexdigest()
    assert pack.id == "default-ioc-v1"
    assert pack.version == "1.0.0"
    assert pack.schema_version == "1"
    assert pack.engine_compat == ">=0.1.0,<0.2.0"
    assert pack.enabled_types == frozenset(SUPPORTED_IOC_TYPES)
    assert pack.context_span == 32
    assert pack.sha256 == expected_sha


def test_validate_pack_cli_success_and_failures(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["validate-pack", str(DEFAULT_PACK_PATH)])
    captured = capsys.readouterr()
    assert code == EXIT_OK, captured.err
    summary = strict_json_loads(captured.out)
    assert summary["id"] == "default-ioc-v1"
    assert summary["version"] == "1.0.0"
    assert summary["compatible"] is True
    assert (
        summary["sha256"] == hashlib.sha256(DEFAULT_PACK_PATH.read_bytes()).hexdigest()
    )

    incompat = _write_pack(tmp_path / "incompat.toml", engine_compat=">=9.0.0")
    assert main(["validate-pack", str(incompat)]) == EXIT_USAGE_ERROR
    assert "requires engine" in capsys.readouterr().err

    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("id = [unclosed\n", encoding="utf-8")
    assert main(["validate-pack", str(bad_toml)]) == EXIT_USAGE_ERROR
    assert "TOML" in capsys.readouterr().err

    assert main(["validate-pack", str(tmp_path / "missing.toml")]) == EXIT_USAGE_ERROR


def test_semver_and_engine_compat_matrix() -> None:
    assert parse_semver("1.2.3").compare(parse_semver("1.2.3+build.9")) == 0
    assert parse_semver("1.2.3-alpha.1").compare(parse_semver("1.2.3-alpha.2")) == -1
    assert parse_semver("1.2.3-alpha").compare(parse_semver("1.2.3")) == -1

    assert is_engine_compatible("0.1.0", ">=0.1.0,<0.2.0") is True
    assert is_engine_compatible("0.1.0", "==0.1.0") is True
    assert is_engine_compatible("0.1.0", "0.1.0") is True
    assert is_engine_compatible("0.1.0", "!=0.2.0,>=0.1.0") is True
    assert is_engine_compatible("0.1.0", ">0.1.0") is False
    assert is_engine_compatible("0.1.0", "<0.1.0") is False
    assert is_engine_compatible("0.1.0", "<=0.0.9") is False
    assert is_engine_compatible("0.1.0", "!=0.1.0") is False
    assert is_engine_compatible("0.2.0", ">=0.1.0,<0.2.0") is False

    for bad_spec in (
        "",
        "~=0.1.0",
        "^0.1.0",
        "=0.1.0",
        ">=0.1.0,",
        "01.0.0",
        ">=0.1.0\n",
    ):
        with pytest.raises(RulePackError):
            parse_engine_compat(bad_spec)


def test_pack_schema_and_toml_hardening_rejections(tmp_path: Path) -> None:
    # Unknown top-level key
    p_unknown = tmp_path / "unknown.toml"
    p_unknown.write_text(
        'extra_key = "nope"\n' + DEFAULT_PACK_PATH.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="Unknown top-level"):
        load_rule_pack(p_unknown)

    # Unknown key inside [exclusions]
    p_unknown_excl = tmp_path / "unknown_excl.toml"
    p_unknown_excl.write_text(
        DEFAULT_PACK_PATH.read_text(encoding="utf-8") + '\nextra_excl = ["x"]\n',
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="Unknown key.*exclusions"):
        load_rule_pack(p_unknown_excl)

    # Wrong schema_version
    with pytest.raises(RulePackError, match="schema_version"):
        load_rule_pack(_write_pack(tmp_path / "sv.toml", schema_version="2"))

    # Invalid pack id
    with pytest.raises(RulePackError, match="pack id"):
        load_rule_pack(_write_pack(tmp_path / "bad_id.toml", pack_id="Bad ID!"))

    # Missing enabled_types key
    p_missing_type = tmp_path / "missing_type.toml"
    p_missing_type.write_text(
        DEFAULT_PACK_PATH.read_text(encoding="utf-8").replace(
            "user_agent = true\n", ""
        ),
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="Missing IOC type"):
        load_rule_pack(p_missing_type)

    # Unknown enabled_types key
    p_extra_type = tmp_path / "extra_type.toml"
    p_extra_type.write_text(
        DEFAULT_PACK_PATH.read_text(encoding="utf-8").replace(
            "user_agent = true\n", "user_agent = true\nemail = true\n"
        ),
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="Unknown IOC type"):
        load_rule_pack(p_extra_type)

    # Boolean passed for span_chars must fail (bool is subclass of int in Python).
    p_bool_ctx = tmp_path / "bool_ctx.toml"
    p_bool_ctx.write_text(
        DEFAULT_PACK_PATH.read_text(encoding="utf-8").replace(
            "span_chars = 32", "span_chars = true"
        ),
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="span_chars"):
        load_rule_pack(p_bool_ctx)

    # Out-of-range span_chars
    with pytest.raises(RulePackError, match="span_chars"):
        load_rule_pack(_write_pack(tmp_path / "big_ctx.toml", span_chars=999))

    # Invalid exclusion IP/CIDR, domain, hash, URL
    with pytest.raises(RulePackError, match="IP/CIDR"):
        load_rule_pack(
            _write_pack(tmp_path / "bad_ip.toml", exclusions={"ips": ["999.0.0.1"]})
        )
    with pytest.raises(RulePackError, match="domain"):
        load_rule_pack(
            _write_pack(
                tmp_path / "bad_dom.toml", exclusions={"domains": ["-bad.example"]}
            )
        )
    with pytest.raises(RulePackError, match="hash"):
        load_rule_pack(
            _write_pack(
                tmp_path / "bad_hash.toml", exclusions={"hashes": ["not-a-hash"]}
            )
        )
    for bad_url in (
        "example.com",
        "https://999.999.999.999/bad",
        "https://[invalid",
        "https:///nohost",
        "https://example.com:99999/",
    ):
        with pytest.raises(RulePackError, match="URL"):
            load_rule_pack(
                _write_pack(tmp_path / "bad_url.toml", exclusions={"urls": [bad_url]})
            )
        with pytest.raises(RulePackError, match="URL prefix"):
            load_rule_pack(
                _write_pack(
                    tmp_path / "bad_up.toml", exclusions={"url_prefixes": [bad_url]}
                )
            )

    # Deeply nested inline arrays fail before tomllib recursion limit
    p_deep = tmp_path / "deep.toml"
    nested = "[" * (MAX_TOML_DEPTH + 3) + "1" + "]" * (MAX_TOML_DEPTH + 3)
    p_deep.write_text(f"a = {nested}\n", encoding="utf-8")
    with pytest.raises(RulePackError, match="nesting depth"):
        load_rule_pack(p_deep)

    # Oversize pack rejected
    p_big = tmp_path / "big.toml"
    p_big.write_bytes(b"#" * (MAX_PACK_BYTES + 1))
    with pytest.raises(RulePackError, match="maximum file size"):
        load_rule_pack(p_big)

    # Invalid UTF-8 rejected
    p_utf8 = tmp_path / "bad_utf8.toml"
    p_utf8.write_bytes(b'id = "\xff\xfe"\n')
    with pytest.raises(RulePackError, match="UTF-8"):
        load_rule_pack(p_utf8)

    # Duplicate keys rejected by tomllib
    p_dup = tmp_path / "dup.toml"
    p_dup.write_text(
        'id = "dup"\n' + DEFAULT_PACK_PATH.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(RulePackError, match="TOML"):
        load_rule_pack(p_dup)


def test_pack_junction_or_symlink_ancestor_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    base = tmp_path / "workspace"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    real_pack = _write_pack(outside / "pack.toml")
    link = base / "escape"
    _create_dir_link(link, outside)
    monkeypatch.chdir(base)

    # Relative path escape rejected
    with pytest.raises(UnsafePathError):
        load_rule_pack("escape/pack.toml", base_dir=base)
    # Absolute path traversing junction/symlink rejected
    with pytest.raises(UnsafePathError):
        load_rule_pack(link / "pack.toml")
    # CLI extract --pack and validate-pack both fail closed with exit 1
    assert (
        main(["extract", str(SYNTHETIC_LOG), "--pack", str(link / "pack.toml")])
        == EXIT_USAGE_ERROR
    )
    assert "symlink" in capsys.readouterr().err or "junction" in capsys.readouterr().err
    assert main(["validate-pack", str(link / "pack.toml")]) == EXIT_USAGE_ERROR
    assert real_pack.is_file()


def test_url_and_ua_extraction_positive_negative_and_linear_time() -> None:
    # Positive URLs (http/https/ftp, IPv4, IPv6 literal, query/fragment, balanced parens)
    assert _extract_line(
        "visit (https://Alerts.Example.COM/wiki/Foo_(bar)?a=1#frag)."
    ) == [("url", "https://alerts.example.com/wiki/Foo_(bar)?a=1#frag")]
    assert _extract_line("dl=http://[2001:0db8::1]:8080/a") == [
        ("url", "http://[2001:db8::1]:8080/a")
    ]
    assert _extract_line("ipurl=http://192.0.2.10:8000/beacon") == [
        ("url", "http://192.0.2.10:8000/beacon")
    ]
    assert _extract_line("ftp=ftp://files.example.org/pub/a.bin") == [
        ("url", "ftp://files.example.org/pub/a.bin")
    ]

    # Negative URLs (must produce zero url matches)
    assert (
        _extract_line(
            "http:// https:///nohost https://999.1.2.3/bad https://-bad.example/x "
            "https://ok.example:99999/x https://ok.example:abc/x nothttps://ok.example/x "
            f"https://example.invalid/{'a' * 2100}",
            enabled_types=frozenset({"url"}),
        )
        == []
    )

    # Positive User-Agents (JSON, KV, HTTP header, CEF, CLF) + Chrome/120.0.0.0 NOT IPv4
    ua_full = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
    assert _extract_line(f'{{"user_agent":"{ua_full}","src":"192.0.2.10"}}') == [
        ("user_agent", ua_full),
        ("ipv4", "192.0.2.10"),
    ]
    assert _extract_line("User-Agent: python-requests/2.32.3") == [
        ("user_agent", "python-requests/2.32.3")
    ]
    assert _extract_line('ua="curl/8.5.0"') == [("user_agent", "curl/8.5.0")]
    # URL inside User-Agent is still extracted cleanly
    assert _extract_line(
        'requestClientApplication="CustomBot/1.0 (+https://bot.example.invalid/info)"'
    ) == [
        ("user_agent", "CustomBot/1.0 (+https://bot.example.invalid/info)"),
        ("url", "https://bot.example.invalid/info"),
    ]
    # CLF quoted UA extracted without treating GET line or referer as UA
    clf = (
        '198.51.100.25 - - [28/Dec/2026:10:15:33 +0000] "GET /status HTTP/1.1" '
        '200 128 "https://ref.example/" "CustomBot/1.0 (+https://bot.example.invalid/info)"'
    )
    assert _extract_line(clf) == [
        ("ipv4", "198.51.100.25"),
        ("url", "https://ref.example/"),
        ("user_agent", "CustomBot/1.0 (+https://bot.example.invalid/info)"),
        ("url", "https://bot.example.invalid/info"),
    ]

    # Negative User-Agents
    assert (
        _extract_line(
            'agent=tool v1.2.3 user_agent="-" user_agent="null" '
            'user_agent="unknown" ua="plain text" '
            f'user_agent="Bot/1.0 {"x" * 600}"'
        )
        == []
    )

    # Pathological inputs finish immediately in linear time
    for bad in ("http://" + "a." * 1200, '"' * 2000, 'user_agent="' + "a" * 2000):
        assert isinstance(_extract_line(bad), list)


def test_url_ua_fixture_dedup_counts_context_and_determinism(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    env1 = tmp_path / "env1.json"
    env2 = tmp_path / "env2.json"
    assert main(["extract", str(URL_UA_LOG), "--envelope-out", str(env1)]) == EXIT_OK
    assert main(["extract", str(URL_UA_LOG), "--envelope-out", str(env2)]) == EXIT_OK
    capsys.readouterr()
    assert env1.read_bytes() == env2.read_bytes()

    envelope = strict_json_loads(env1.read_text(encoding="utf-8"))
    assert validate_envelope(envelope) == []
    assert envelope["pack"] == {"name": "default-ioc-v1", "version": "1.0.0"}

    # Verify exact dedup counts across repeated URL, IPv4, and UA occurrences.
    by_val: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for finding in envelope["findings"]:
        key = (finding["ext_ioc_type"], finding["ext_ioc_value"])
        by_val.setdefault(key, []).append(finding)
        assert isinstance(finding["ext_ioc_context"], str)
        assert len(finding["ext_ioc_context"]) >= 1
        assert len(finding["finding_id"]) == 64

    assert len(by_val[("ipv4", "192.0.2.10")]) == 2
    assert all(f["ext_ioc_dedup_count"] == 2 for f in by_val[("ipv4", "192.0.2.10")])
    url_key = ("url", "https://c2-node.sub.example/api/beacon?id=42#top")
    assert len(by_val[url_key]) == 2
    assert all(f["ext_ioc_dedup_count"] == 2 for f in by_val[url_key])
    assert len(by_val[("user_agent", "curl/8.5.0")]) == 2
    assert all(
        f["ext_ioc_dedup_count"] == 2 for f in by_val[("user_agent", "curl/8.5.0")]
    )
    # Hash embedded inside IPv6 URL is still extracted.
    assert (
        "sha256",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ) in by_val
    # Chrome/120.0.0.0 inside User-Agent MUST NOT be falsely extracted as IPv4.
    assert ("ipv4", "120.0.0.0") not in by_val
    # Negative fixture lines produce no bogus URL or UA findings.
    assert ("url", "https://999.1.2.3/bad") not in by_val
    assert ("user_agent", "tool") not in by_val
    # Unique finding_ids per distinct occurrence location.
    ids = [f["finding_id"] for f in envelope["findings"]]
    assert len(ids) == len(set(ids))


def test_rule_pack_changes_alone_update_metadata_toggles_and_exclusions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Pack A: metadata + tighter context span (8 chars) + disable url so embedded domain surfaces
    pack_a = _write_pack(
        tmp_path / "pack_a.toml",
        pack_id="triage-no-url",
        version="2.0.0",
        enabled={"url": False, "user_agent": False},
        span_chars=8,
        exclusions={
            "domains": ["*.example.org"],
            "ips": ["192.0.2.0/24"],
            "hashes": ["d41d8cd98f00b204e9800998ecf8427e"],
        },
    )
    out_default = tmp_path / "default.json"
    out_a = tmp_path / "a.json"
    assert (
        main(["extract", str(SYNTHETIC_LOG), "--envelope-out", str(out_default)])
        == EXIT_OK
    )
    assert (
        main(
            [
                "extract",
                str(SYNTHETIC_LOG),
                "--pack",
                str(pack_a),
                "--envelope-out",
                str(out_a),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()

    env_default = strict_json_loads(out_default.read_text(encoding="utf-8"))
    env_a = strict_json_loads(out_a.read_text(encoding="utf-8"))
    assert validate_envelope(env_default) == []
    assert validate_envelope(env_a) == []

    # Metadata & SHA-256 change strictly from pack file edit without engine changes
    assert env_a["pack"] == {"name": "triage-no-url", "version": "2.0.0"}
    assert env_a["ext_ioc_pack_id"] == "triage-no-url"
    assert env_a["ext_ioc_pack_version"] == "2.0.0"
    assert env_a["ext_ioc_pack_sha256"] != env_default["ext_ioc_pack_sha256"]
    assert (
        env_a["ext_ioc_pack_sha256"] == hashlib.sha256(pack_a.read_bytes()).hexdigest()
    )

    extracted_a = {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in env_a["findings"]}
    # Disabling url reveals embedded domain c2-node.sub.example
    assert ("url", "https://c2-node.sub.example/api") not in extracted_a
    assert ("domain", "c2-node.sub.example") in extracted_a
    # Exclusions remove wildcard domain, CIDR IP, and hash
    assert ("domain", "alerts.example.org") not in extracted_a
    assert ("ipv4", "192.0.2.10") not in extracted_a
    assert ("md5", "d41d8cd98f00b204e9800998ecf8427e") not in extracted_a
    # Unexcluded indicators remain
    assert ("ipv4", "198.51.100.25") in extracted_a
    assert ("domain", "beacon.example.com") in extracted_a
    # Context span reflects pack setting (span_chars = 8); raw IPv6 token is longer than RFC 5952 value
    for finding in env_a["findings"]:
        if finding["ext_ioc_type"] != "ipv6":
            assert len(finding["ext_ioc_context"]) <= len(finding["ext_ioc_value"]) + 16
        assert finding["rule_version"] == "2.0.0"

    # Pack B: metadata-only change (id/version) updates checksum & pack header without changing findings set
    pack_b = _write_pack(
        tmp_path / "pack_b.toml",
        pack_id="triage-meta-only",
        version="1.0.0",
        span_chars=0,
    )
    out_b = tmp_path / "b.json"
    assert (
        main(
            [
                "extract",
                str(SYNTHETIC_LOG),
                "--pack",
                str(pack_b),
                "--envelope-out",
                str(out_b),
            ]
        )
        == EXIT_OK
    )
    capsys.readouterr()
    env_b = strict_json_loads(out_b.read_text(encoding="utf-8"))
    assert env_b["pack"] == {"name": "triage-meta-only", "version": "1.0.0"}
    assert env_b["ext_ioc_pack_sha256"] != env_default["ext_ioc_pack_sha256"]
    assert {(f["ext_ioc_type"], f["ext_ioc_value"]) for f in env_b["findings"]} == {
        (f["ext_ioc_type"], f["ext_ioc_value"]) for f in env_default["findings"]
    }
    assert all(
        f["ext_ioc_context"] == f["ext_ioc_value"]
        or f["ext_ioc_context"].lower() == f["ext_ioc_value"].lower()
        for f in env_b["findings"]
        if f["ext_ioc_type"] != "ipv6"
    )

    # All-disabled pack yields exit code 2 (no findings) cleanly
    pack_none = _write_pack(
        tmp_path / "pack_none.toml",
        enabled={t: False for t in SUPPORTED_IOC_TYPES},
    )
    assert (
        main(
            [
                "extract",
                str(SYNTHETIC_LOG),
                "--pack",
                str(pack_none),
                "--envelope-out",
                str(tmp_path / "none.json"),
            ]
        )
        == EXIT_NO_FINDINGS
    )


def test_extract_pack_incompatible_fails_closed_cp1252_safe(tmp_path: Path) -> None:
    incompat = _write_pack(tmp_path / "future.toml", engine_compat=">=2.0.0")
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "ioc_timeline.cli",
            "extract",
            str(SYNTHETIC_LOG),
            "--pack",
            str(incompat),
        ],
        env=env,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == EXIT_USAGE_ERROR
    assert proc.stdout == b""
    assert b"requires engine" in proc.stderr


def test_review_r1_dos_and_scaling_guards() -> None:
    # 1. BLOCKER: 100 KB escaped-quote flood in _read_quoted_value / Pass 2
    payload_quotes = '"' + '\\"' * 50_000
    t0 = time.perf_counter()
    assert _extract_line(payload_quotes) == []
    elapsed_quotes = time.perf_counter() - t0
    assert elapsed_quotes < 0.5, f"escaped quote scan too slow: {elapsed_quotes:.3f}s"

    # 2. MAJOR-2: 100 KB dotless domain/IPv4 backtracking inputs
    t1 = time.perf_counter()
    assert _extract_line("x" * 100_000) == []
    assert _extract_line("1" * 100_000) == []
    elapsed_nodot = time.perf_counter() - t1
    assert elapsed_nodot < 0.5, f"dotless scan too slow: {elapsed_nodot:.3f}s"

    # 3. MAJOR-3: Dense 100 KB IPv4 and URL lines with _IntervalSet bisect
    t2 = time.perf_counter()
    res_ips = _extract_line("192.0.2.1 " * 10_000)
    elapsed_ips = time.perf_counter() - t2
    assert len(res_ips) == 10_000
    assert elapsed_ips < 2.0, f"dense IPv4 scan too slow: {elapsed_ips:.3f}s"

    t3 = time.perf_counter()
    res_urls = _extract_line("http://a.co " * 8_500)
    elapsed_urls = time.perf_counter() - t3
    assert len(res_urls) == 8_500
    assert elapsed_urls < 2.0, f"dense URL scan too slow: {elapsed_urls:.3f}s"


def test_review_r1_inline_ua_http_protocol_and_context_controls() -> None:
    # 4. MAJOR-4: inline User-Agent: must NOT swallow trailing KV IOCs
    assert _extract_line('msg="GET /" User-Agent: curl/8.5.0 src=192.0.2.10') == [
        ("user_agent", "curl/8.5.0"),
        ("ipv4", "192.0.2.10"),
    ]
    # Comment with '=' inside parens is preserved while trailing src= still breaks cleanly
    assert _extract_line(
        "msg=hi User-Agent: CustomBot/1.0 (v=2) src=198.51.100.25"
    ) == [
        ("user_agent", "CustomBot/1.0 (v=2)"),
        ("ipv4", "198.51.100.25"),
    ]
    # Standalone header line still reads full value including spaces
    assert _extract_line(
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36"
    ) == [
        (
            "user_agent",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0 Safari/537.36",
        )
    ]

    # 9. MINOR: Pass 2 rejects HTTP/ protocol version tokens
    assert _extract_line('log "HTTP/1.1 (ok)" 200') == []

    # 9. MINOR: Context strips tab/C1/bidi control chars
    line = "pre\t\x85\u202esrc=192.0.2.10\u200bpost"
    line_no, record = parse_stream_bytes(line.encode("utf-8"), "ctx.log")[0]
    match = extract_iocs_from_record(record, line_no)[0]
    assert "\t" not in match.context
    assert "\x85" not in match.context
    assert "\u202e" not in match.context
    assert "\u200b" not in match.context


def test_review_r1_url_exclusions_toml_4quote_dotted_keys_and_semver(
    tmp_path: Path,
) -> None:
    # 5. MAJOR-5: URL & prefix exclusions canonicalize scheme+host while preserving path case
    pack = load_rule_pack(
        _write_pack(
            tmp_path / "url_excl.toml",
            exclusions={
                "urls": ["HTTPS://Beacon.Example.COM/Api"],
                "url_prefixes": ["HTTPS://Alerts.Example.COM/pub/"],
            },
        )
    )
    assert pack.is_excluded("url", "https://beacon.example.com/Api") is True
    assert pack.is_excluded("url", "https://beacon.example.com/api") is False
    assert pack.is_excluded("url", "https://alerts.example.com/pub/file") is True
    assert pack.is_excluded("url", "https://alerts.example.com/Pub/file") is False

    # 6. MAJOR-6: 4-quote multiline closing delimiter must not hide subsequent nesting
    four_quote = (
        'desc = """hello""""\n'
        + "a = "
        + "[" * (MAX_TOML_DEPTH + 3)
        + "1"
        + "]" * (MAX_TOML_DEPTH + 3)
        + "\n"
    )
    p_4q = tmp_path / "four_quote.toml"
    p_4q.write_text(four_quote, encoding="utf-8")
    with pytest.raises(RulePackError, match="nesting depth"):
        load_rule_pack(p_4q)

    # 6. MAJOR-6: 2000-segment dotted key assignment & table header rejected
    p_dotted = tmp_path / "dotted.toml"
    p_dotted.write_text("a." * 1999 + "a = 1\n", encoding="utf-8")
    with pytest.raises(RulePackError, match="key nesting depth"):
        load_rule_pack(p_dotted)

    p_header = tmp_path / "dotted_header.toml"
    p_header.write_text("[" + "a." * 1999 + "a]\n", encoding="utf-8")
    with pytest.raises(RulePackError, match="key nesting depth"):
        load_rule_pack(p_header)

    # 8. MINOR: Oversize SemVer numeric components raise RulePackError, not ValueError
    with pytest.raises(RulePackError, match="digits"):
        parse_semver("1" * 5000 + ".0.0")
    with pytest.raises(RulePackError, match="digits"):
        parse_semver("1.0.0-" + "9" * 25)


def test_review_r1_windows_drive_relative_and_ads_rejected(tmp_path: Path) -> None:
    from ioc_timeline.paths import validate_output_path, validate_pack_path

    # Drive-relative paths rejected cross-platform
    with pytest.raises(UnsafePathError, match="drive-relative"):
        validate_pack_path("C:pack.toml")
    with pytest.raises(UnsafePathError, match="drive-relative"):
        validate_output_path("C:out.json")

    if os.name == "nt":
        with pytest.raises(UnsafePathError, match="alternate data stream"):
            validate_pack_path(str(tmp_path / "pack.toml:hidden"))
        with pytest.raises(UnsafePathError, match="alternate data stream"):
            validate_output_path("out.json:stream")

    # Relative path resolution respects explicit base_dir (not ambient cwd)
    base = tmp_path / "explicit_base"
    base.mkdir()
    p = _write_pack(base / "pack.toml")
    assert validate_pack_path("pack.toml", base_dir=base) == p.resolve()
