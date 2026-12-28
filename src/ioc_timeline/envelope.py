"""Koality Findings Envelope v0 builder, validator, and deterministic serializer.

Vendored schema provenance: ``Koality-Assured/koality-findings-normalizer@fb3e585``.
"""

from __future__ import annotations

import hashlib
import importlib.resources
import json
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


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token!r}")


def strict_json_loads(text: str) -> Any:
    """Parse JSON strictly per RFC 8259, rejecting NaN/Infinity/-Infinity."""
    return json.loads(text, parse_constant=_reject_json_constant)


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
    """Parse an RFC 3339 timestamp with timezone and return canonical UTC ending in 'Z'."""
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    raw = value.strip()
    if not raw or ("T" not in raw and "t" not in raw):
        raise ValueError(f"Invalid RFC 3339 timestamp: {value!r}")

    iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    parsed = datetime.fromisoformat(iso_candidate)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must include a timezone designator: {value!r}")

    utc_dt = parsed.astimezone(timezone.utc)
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return utc_dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac}Z"
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%SZ")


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
) -> dict[str, Any]:
    """Assemble a top-level Koality Findings Envelope v0 dict."""
    return {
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
    """Validate an envelope dict against the frozen v0 schema."""
    resolved_schema = schema if schema is not None else load_envelope_v0_schema()
    validator = Draft202012Validator(
        resolved_schema, format_checker=_build_format_checker()
    )
    errors: list[str] = []
    for err in validator.iter_errors(data):
        json_path = ".".join(str(part) for part in err.absolute_path) or "$"
        errors.append(f"{json_path}: {err.message}")
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        for idx, finding in enumerate(data["findings"]):
            if not isinstance(finding, dict):
                continue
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
    return sorted(errors)
