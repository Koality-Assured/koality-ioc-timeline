"""Koality Findings Envelope v0 builder, validator, and deterministic serializer.

Vendored schema provenance: ``Koality-Assured/koality-findings-normalizer@fb3e585``.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

from ioc_timeline import (
    DIALECT_VERSION,
    ENGINE_NAME,
    ENVELOPE_VERSION,
    OUTPUT_DIALECT,
    PACK_NAME,
    PACK_VERSION,
    __version__,
)
from ioc_timeline.extractor import IOCMatch

SCHEMA_FILENAME = "findings-envelope-v0.schema.json"
_LOCATION_HASH_FIELDS = (
    "path",
    "start_line",
    "start_column",
    "end_line",
    "purl",
    "method",
    "endpoint",
)
_HIGH_CONFIDENCE_TYPES = frozenset({"ipv4", "ipv6", "md5", "sha1", "sha256"})
_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_RFC3339_ANY_RE = re.compile(
    r"\A\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})\Z"
)
_RFC3339_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\Z")
_EXT_KEY_RE = re.compile(r"\Aext_[a-z0-9]+_[a-z0-9_]+\Z")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def _parse_strict_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"Non-finite JSON float not allowed: {token!r}")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON object key not allowed: {key!r}")
        obj[key] = val
    return obj


def _reject_lone_surrogates(value: Any) -> None:
    """Iteratively reject lone UTF-16 surrogates (0xD800..0xDFFF) in parsed JSON."""
    stack: list[Any] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            for ch in item:
                code = ord(ch)
                if 0xD800 <= code <= 0xDFFF:
                    raise ValueError(
                        f"Lone UTF-16 surrogate code point not allowed: U+{code:04X}"
                    )
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259.

    Rejects NaN/Infinity/-Infinity, non-finite floats (e.g. 1e999), duplicate object
    keys, and lone UTF-16 surrogate code points (raw or decoded from \\uD800..).
    """
    parsed = json.loads(
        text,
        parse_constant=_reject_json_constant,
        parse_float=_parse_strict_float,
        object_pairs_hook=_reject_duplicate_keys,
    )
    _reject_lone_surrogates(parsed)
    return parsed


def sha256_hex(text: str) -> str:
    """Return lowercase SHA-256 hex digest of UTF-8 encoded text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    """Serialize an object to compact canonical RFC 8259 JSON."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def serialize_envelope(envelope: dict[str, Any]) -> str:
    """Serialize an envelope deterministically (sorted keys, 2-space indent, LF)."""
    return (
        json.dumps(
            envelope,
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    ).replace("\r\n", "\n")


def serialize_jsonl(rows: list[dict[str, Any]]) -> str:
    """Serialize dicts as deterministic compact JSONL with LF line endings."""
    if not rows:
        return ""
    return "".join(canonical_json(row) + "\n" for row in rows)


def normalize_rfc3339_utc(value: str) -> str:
    """Parse a strict RFC 3339 timestamp with timezone and return canonical UTC 'Z'.

    Rejects surrounding whitespace, CR/LF characters, missing timezone designators,
    and offsets lacking a colon.
    """
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    if "\n" in value or "\r" in value or value != value.strip():
        raise ValueError(
            f"Timestamp must not contain surrounding whitespace or newlines: {value!r}"
        )
    if not _RFC3339_ANY_RE.match(value):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValueError(f"Timestamp overflows UTC range: {value!r}") from exc
    base = (
        f"{utc_dt.year:04d}-{utc_dt.month:02d}-{utc_dt.day:02d}"
        f"T{utc_dt.hour:02d}:{utc_dt.minute:02d}:{utc_dt.second:02d}"
    )
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z"
    return f"{base}Z"


def compute_evidence_hash(snippet: str) -> str:
    """Compute SHA-256 hex digest of the cited log line snippet."""
    return sha256_hex(snippet)


def compute_finding_id(
    *,
    scanner_name: str,
    rule_id: str,
    rule_version: str | None,
    location: dict[str, Any],
    evidence_hash: str,
) -> str:
    """Compute deterministic finding_id matching koality-findings-normalizer v0.

    Hash inputs: (scanner.name, rule_id, rule_version, normalized location, evidence_hash).
    Strictly excludes timestamps, ext_* fields, scanner.version, message, severity,
    and confidence.
    """
    normalized_location = {
        key: location[key]
        for key in _LOCATION_HASH_FIELDS
        if key in location and location[key] is not None
    }
    payload = {
        "evidence_hash": evidence_hash,
        "location": normalized_location,
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner_name": scanner_name,
    }
    return sha256_hex(canonical_json(payload))


def build_finding(
    match: IOCMatch,
    *,
    ingested_at: str,
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
    rule_version: str = PACK_VERSION,
    dedup_count: int = 1,
) -> dict[str, Any]:
    """Convert an ``IOCMatch`` into a canonical Envelope v0 finding dict."""
    rule_id = f"ioc.{match.ioc_type}"
    location: dict[str, Any] = {
        "path": match.record.source_path,
        "start_column": match.start_column,
        "start_line": match.line_number,
    }
    evidence_hash = compute_evidence_hash(match.record.raw_line)
    finding_id = compute_finding_id(
        scanner_name=engine_name,
        rule_id=rule_id,
        rule_version=rule_version,
        location=location,
        evidence_hash=evidence_hash,
    )
    timestamps: dict[str, str] = {"ingested_at": ingested_at}
    if match.record.normalized_utc_timestamp is not None:
        timestamps["scan_time"] = match.record.normalized_utc_timestamp

    confidence = "high" if match.ioc_type in _HIGH_CONFIDENCE_TYPES else "medium"
    return {
        "confidence": confidence,
        "envelope_version": ENVELOPE_VERSION,
        "evidence_hash": evidence_hash,
        "ext_ioc_byte_offset": match.byte_offset,
        "ext_ioc_context": match.context,
        "ext_ioc_dedup_count": dedup_count,
        "ext_ioc_line_byte_offset": match.record.byte_offset,
        "ext_ioc_type": match.ioc_type,
        "ext_ioc_value": match.value,
        "finding_id": finding_id,
        "location": location,
        "message": f"Extracted {match.ioc_type}: {match.value}",
        "rule_id": rule_id,
        "rule_version": rule_version,
        "scanner": {
            "dialect_version": DIALECT_VERSION,
            "name": engine_name,
            "output_dialect": OUTPUT_DIALECT,
            "version": engine_version,
        },
        "severity": "info",
        "timestamps": timestamps,
    }


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return findings sorted deterministically using Envelope v0 canonical order."""
    return sorted(
        findings,
        key=lambda f: (
            f["finding_id"],
            f["scanner"]["name"],
            f["scanner"]["version"],
            f["rule_id"],
            f["location"]["path"],
            f["location"].get("start_line") or 0,
            f["location"].get("start_column") or 0,
            f["evidence_hash"],
            f["severity"],
            f["confidence"],
            f.get("message") or "",
            f["timestamps"].get("scan_time") or "",
            canonical_json(f),
        ),
    )


def build_envelope(
    findings: list[dict[str, Any]],
    *,
    engine_name: str = ENGINE_NAME,
    engine_version: str = __version__,
    pack_name: str = PACK_NAME,
    pack_version: str = PACK_VERSION,
    pack_schema_version: str | None = None,
    pack_sha256: str | None = None,
    pack_engine_compat: str | None = None,
) -> dict[str, Any]:
    """Assemble a top-level Koality Findings Envelope v0 dict."""
    envelope: dict[str, Any] = {
        "engine": {
            "name": engine_name,
            "version": engine_version,
        },
        "envelope_version": ENVELOPE_VERSION,
        "findings": sort_findings(findings),
        "pack": {
            "name": pack_name,
            "version": pack_version,
        },
    }
    if pack_name:
        envelope["ext_ioc_pack_id"] = pack_name
    if pack_version:
        envelope["ext_ioc_pack_version"] = pack_version
    if pack_schema_version is not None:
        envelope["ext_ioc_pack_schema_version"] = pack_schema_version
    if pack_sha256 is not None:
        envelope["ext_ioc_pack_sha256"] = pack_sha256
    if pack_engine_compat is not None:
        envelope["ext_ioc_pack_engine_compat"] = pack_engine_compat
    return envelope


def _schema_path() -> Path:
    try:
        pkg_schema = (
            importlib.resources.files("ioc_timeline") / "schemas" / SCHEMA_FILENAME
        )
        if pkg_schema.is_file():
            return Path(str(pkg_schema))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_schema = Path(__file__).resolve().parents[2] / "schemas" / SCHEMA_FILENAME
    if repo_schema.is_file():
        return repo_schema

    raise FileNotFoundError(f"Could not locate canonical schema {SCHEMA_FILENAME}")


def load_envelope_v0_schema() -> dict[str, Any]:
    """Load the vendored Draft 2020-12 findings envelope v0 schema."""
    return strict_json_loads(_schema_path().read_text(encoding="utf-8"))


def _build_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        normalize_rfc3339_utc(value)
        return True

    return checker


def validate_envelope(
    data: Any,
    schema: dict[str, Any] | None = None,
) -> list[str]:
    """Validate an envelope dict against the frozen v0 schema with strict \\A...\\Z checks."""
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")

    # Enforce strict \A...\Z matching because Python's re '$' accepts a trailing '\n'.
    if isinstance(data, dict):
        for key in data:
            if isinstance(key, str) and key.startswith("ext_"):
                if not _EXT_KEY_RE.match(key):
                    errors.append(
                        f"{key!r}: extension key must strictly match ^ext_[a-z0-9]+_[a-z0-9_]+$"
                    )
        if isinstance(data.get("findings"), list):
            for idx, finding in enumerate(data["findings"]):
                if not isinstance(finding, dict):
                    continue
                for key in finding:
                    if isinstance(key, str) and key.startswith("ext_"):
                        if not _EXT_KEY_RE.match(key):
                            errors.append(
                                f"findings.{idx}.{key!r}: extension key must strictly match ^ext_[a-z0-9]+_[a-z0-9_]+$"
                            )
                for hash_field in ("finding_id", "evidence_hash"):
                    hash_val = finding.get(hash_field)
                    if isinstance(hash_val, str) and not _SHA256_RE.match(hash_val):
                        errors.append(
                            f"findings.{idx}.{hash_field}: must strictly match 64 lowercase hex chars"
                        )
                timestamps = finding.get("timestamps")
                if isinstance(timestamps, dict):
                    for ts_field in ("ingested_at", "scan_time"):
                        ts_val = timestamps.get(ts_field)
                        if ts_val is None or not isinstance(ts_val, str):
                            continue
                        if not _RFC3339_UTC_RE.match(ts_val):
                            errors.append(
                                f"findings.{idx}.timestamps.{ts_field}: must strictly match RFC 3339 UTC without trailing newline"
                            )
                        else:
                            try:
                                normalize_rfc3339_utc(ts_val)
                            except ValueError as exc:
                                errors.append(
                                    f"findings.{idx}.timestamps.{ts_field}: {exc}"
                                )
                location = finding.get("location")
                if not isinstance(location, dict):
                    continue
                start_line = location.get("start_line")
                end_line = location.get("end_line")
                if (
                    isinstance(start_line, int)
                    and not isinstance(start_line, bool)
                    and isinstance(end_line, int)
                    and not isinstance(end_line, bool)
                    and end_line < start_line
                ):
                    errors.append(
                        f"findings.{idx}.location.end_line: "
                        f"end_line ({end_line}) must be >= start_line ({start_line})"
                    )
    return sorted(set(errors))
