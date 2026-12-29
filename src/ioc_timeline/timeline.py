"""Deterministic timeline merge, clock-skew reporting, and JSONL/CSV serialization."""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from ioc_timeline import ENGINE_NAME, TIMELINE_SCHEMA_VERSION, __version__
from ioc_timeline.envelope import (
    canonical_json,
    normalize_rfc3339_utc,
    sha256_hex,
)
from ioc_timeline.macb import MacbRecord
from ioc_timeline.records import LogRecord

CLOCK_SKEW_ALGORITHM = "anchor-or-explicit-v1"
MAX_OFFSET_SECONDS = 10 * 365 * 86_400  # ±10 years bound
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)

_OFFSET_SECONDS_RE = re.compile(r"\A([+-]?)([0-9]+)(?:\.([0-9]{1,6}))?\Z")
_NUMERIC_CSV_RE = re.compile(r"\A-?[0-9]+(?:\.[0-9]+)?\Z")
_FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r", "\n")
_RFC3339_UTC_PARSE_RE = re.compile(
    r"\A([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?Z\Z"
)

TIMELINE_CSV_COLUMNS: tuple[str, ...] = (
    "schema_version",
    "event_id",
    "sort_timestamp",
    "normalized_utc_timestamp",
    "adjusted_utc_timestamp",
    "raw_timestamp",
    "precision",
    "clock_skew_offset_seconds",
    "clock_skew_applied",
    "source_path",
    "source_format",
    "line_number",
    "byte_offset",
    "macb",
    "event_type",
    "host",
    "user",
    "filename",
    "normalized_message",
)
_NUMERIC_CSV_COLUMNS = frozenset(
    {"line_number", "byte_offset", "clock_skew_offset_seconds"}
)


class TimelineError(ValueError):
    """Raised on invalid clock-skew specs, overflows, or timeline assembly errors."""


@dataclass(frozen=True)
class SkewAnchor:
    """Single operator-supplied anchor observation mapping observed UTC to reference UTC."""

    source_path: str
    observed_utc: str
    reference_utc: str
    offset_us: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "observed_utc": self.observed_utc,
            "offset_microseconds": self.offset_us,
            "offset_seconds": format_offset_seconds(self.offset_us),
            "reference_utc": self.reference_utc,
        }


@dataclass(frozen=True)
class SourceSkew:
    """Resolved per-source clock-skew offset with full provenance."""

    source_path: str
    method: str  # "none" | "explicit" | "anchor_median"
    offset_us: int
    anchors: tuple[SkewAnchor, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "anchor_count": len(self.anchors),
            "method": self.method,
            "offset_microseconds": self.offset_us,
            "offset_seconds": format_offset_seconds(self.offset_us),
        }
        if self.anchors:
            offsets = [a.offset_us for a in self.anchors]
            data["anchors"] = [a.to_dict() for a in self.anchors]
            data["max_offset_seconds"] = format_offset_seconds(max(offsets))
            data["min_offset_seconds"] = format_offset_seconds(min(offsets))
        return data


@dataclass(frozen=True)
class TimelineEvent:
    """Canonical merged timeline event retaining raw timestamps and skew metadata."""

    event_id: str
    source_path: str
    source_format: str
    line_number: int
    byte_offset: int
    raw_timestamp: str | None
    normalized_utc_timestamp: str | None
    adjusted_utc_timestamp: str | None
    precision: str
    clock_skew_offset_us: int
    clock_skew_applied: bool
    normalized_message: str
    macb: str | None = None
    event_type: str | None = None
    host: str | None = None
    user: str | None = None
    filename: str | None = None
    inode: str | None = None
    plaso_source: str | None = None
    plaso_sourcetype: str | None = None
    notes: str | None = None
    schema_version: str = TIMELINE_SCHEMA_VERSION

    @property
    def sort_timestamp(self) -> str | None:
        return (
            self.adjusted_utc_timestamp
            if self.clock_skew_applied
            else self.normalized_utc_timestamp
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "adjusted_utc_timestamp": self.adjusted_utc_timestamp,
            "byte_offset": self.byte_offset,
            "clock_skew_applied": self.clock_skew_applied,
            "clock_skew_offset_microseconds": self.clock_skew_offset_us,
            "clock_skew_offset_seconds": format_offset_seconds(
                self.clock_skew_offset_us
            ),
            "event_id": self.event_id,
            "event_type": self.event_type,
            "filename": self.filename,
            "host": self.host,
            "inode": self.inode,
            "line_number": self.line_number,
            "macb": self.macb,
            "normalized_message": self.normalized_message,
            "normalized_utc_timestamp": self.normalized_utc_timestamp,
            "notes": self.notes,
            "plaso_source": self.plaso_source,
            "plaso_sourcetype": self.plaso_sourcetype,
            "precision": self.precision,
            "raw_timestamp": self.raw_timestamp,
            "record_type": "event",
            "schema_version": self.schema_version,
            "sort_timestamp": self.sort_timestamp,
            "source_format": self.source_format,
            "source_path": self.source_path,
            "user": self.user,
        }


def format_offset_seconds(offset_us: int) -> str:
    """Format an exact integer microsecond offset as a canonical decimal second string."""
    if offset_us == 0:
        return "0"
    sign = "-" if offset_us < 0 else ""
    abs_us = abs(offset_us)
    whole, frac = divmod(abs_us, 1_000_000)
    if frac == 0:
        return f"{sign}{whole}"
    frac_str = f"{frac:06d}".rstrip("0")
    return f"{sign}{whole}.{frac_str}"


def parse_offset_seconds_to_us(raw: str) -> int:
    """Parse a strict ASCII decimal second offset into exact integer microseconds."""
    match = _OFFSET_SECONDS_RE.match(raw)
    if not match:
        raise TimelineError(f"Invalid clock-skew offset seconds: {raw!r}")
    sign = -1 if match.group(1) == "-" else 1
    whole_str = match.group(2)
    if len(whole_str) > 12:
        raise TimelineError(f"Clock-skew offset out of bounds: {raw!r}")
    whole = int(whole_str)
    frac_str = match.group(3)
    frac = int(frac_str.ljust(6, "0")) if frac_str else 0
    total_us = sign * (whole * 1_000_000 + frac)
    max_us = MAX_OFFSET_SECONDS * 1_000_000
    if abs(total_us) > max_us:
        raise TimelineError(
            f"Clock-skew offset exceeds ±{MAX_OFFSET_SECONDS}s bound: {raw!r}"
        )
    return total_us


def _rfc3339_utc_to_datetime(value: str) -> datetime:
    """Parse a canonical RFC 3339 UTC ``Z`` timestamp into an aware UTC ``datetime``."""
    match = _RFC3339_UTC_PARSE_RE.match(value)
    if not match:
        raise TimelineError(f"Invalid RFC 3339 UTC timestamp: {value!r}")
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
    hour, minute, second = (
        int(match.group(4)),
        int(match.group(5)),
        int(match.group(6)),
    )
    frac = match.group(7)
    microsecond = int(frac[:6].ljust(6, "0")) if frac else 0
    try:
        return datetime(
            year, month, day, hour, minute, second, microsecond, tzinfo=timezone.utc
        )
    except ValueError as exc:
        raise TimelineError(f"Invalid calendar timestamp {value!r}: {exc}") from exc


def _datetime_to_epoch_us(dt: datetime) -> int:
    delta = dt - _EPOCH_UTC
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def _format_utc_datetime(dt: datetime) -> str:
    base = (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}"
        f"T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
    )
    if dt.microsecond:
        frac = f"{dt.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z"
    return f"{base}Z"


def _apply_offset_utc(
    utc_ts: str, offset_us: int, *, strict: bool = True
) -> str | None:
    if offset_us == 0:
        return utc_ts
    dt = _rfc3339_utc_to_datetime(utc_ts)
    try:
        adjusted = dt + timedelta(microseconds=offset_us)
    except OverflowError as exc:
        if strict:
            raise TimelineError(
                f"Applying clock-skew offset {format_offset_seconds(offset_us)}s to "
                f"{utc_ts!r} overflows UTC datetime range"
            ) from exc
        return None
    return _format_utc_datetime(adjusted)


def parse_source_offset_spec(spec: str) -> tuple[str, int]:
    """Parse ``SOURCE=SECONDS`` CLI specification."""
    if "=" not in spec:
        raise TimelineError(
            f"Invalid --source-offset {spec!r}: expected SOURCE=SECONDS"
        )
    source, offset_raw = spec.rsplit("=", 1)
    if not source:
        raise TimelineError(f"Empty source in --source-offset {spec!r}")
    return source, parse_offset_seconds_to_us(offset_raw)


def parse_skew_anchor_spec(spec: str) -> SkewAnchor:
    """Parse ``SOURCE=OBSERVED_UTC@REFERENCE_UTC`` CLI specification."""
    if "=" not in spec:
        raise TimelineError(
            f"Invalid --skew-anchor {spec!r}: expected SOURCE=OBSERVED_UTC@REFERENCE_UTC"
        )
    source, pair = spec.rsplit("=", 1)
    if not source:
        raise TimelineError(f"Empty source in --skew-anchor {spec!r}")
    if pair.count("@") != 1:
        raise TimelineError(
            f"Invalid --skew-anchor {spec!r}: expected OBSERVED_UTC@REFERENCE_UTC"
        )
    observed_raw, reference_raw = pair.split("@", 1)
    try:
        observed_utc = normalize_rfc3339_utc(observed_raw)
        reference_utc = normalize_rfc3339_utc(reference_raw)
    except ValueError as exc:
        raise TimelineError(
            f"Invalid timestamp in --skew-anchor {spec!r}: {exc}"
        ) from exc

    observed_dt = _rfc3339_utc_to_datetime(observed_utc)
    reference_dt = _rfc3339_utc_to_datetime(reference_utc)
    offset_us = _datetime_to_epoch_us(reference_dt) - _datetime_to_epoch_us(observed_dt)
    max_us = MAX_OFFSET_SECONDS * 1_000_000
    if abs(offset_us) > max_us:
        raise TimelineError(
            f"Anchor offset exceeds ±{MAX_OFFSET_SECONDS}s bound in --skew-anchor {spec!r}"
        )
    return SkewAnchor(
        source_path=source,
        observed_utc=observed_utc,
        reference_utc=reference_utc,
        offset_us=offset_us,
    )


def compute_clock_skew_map(
    source_paths: Sequence[str],
    *,
    explicit_offsets: dict[str, int] | None = None,
    anchors: Sequence[SkewAnchor] = (),
) -> dict[str, SourceSkew]:
    """Compute deterministic per-source skew offsets from explicit values or anchors.

    Sign convention: ``adjusted_utc = normalized_utc + offset_seconds``.
    When multiple anchors exist for a source, uses exact integer median.
    Rejects unknown sources and conflicting explicit+anchor specs for one source.
    """
    known_sources = sorted(set(source_paths))
    known_set = set(known_sources)
    explicit = explicit_offsets or {}

    grouped_anchors: dict[str, list[SkewAnchor]] = {}
    for anchor in anchors:
        if anchor.source_path not in known_set:
            raise TimelineError(
                f"Clock-skew anchor references unknown source {anchor.source_path!r}"
            )
        grouped_anchors.setdefault(anchor.source_path, []).append(anchor)

    for src in explicit:
        if src not in known_set:
            raise TimelineError(f"Clock-skew offset references unknown source {src!r}")
        if src in grouped_anchors:
            raise TimelineError(
                f"Conflicting clock-skew specs for source {src!r}: "
                "cannot specify both --source-offset and --skew-anchor"
            )

    result: dict[str, SourceSkew] = {}
    for src in known_sources:
        if src in explicit:
            result[src] = SourceSkew(
                source_path=src,
                method="explicit",
                offset_us=explicit[src],
            )
        elif src in grouped_anchors:
            src_anchors = tuple(
                sorted(
                    grouped_anchors[src],
                    key=lambda a: (a.observed_utc, a.reference_utc, a.offset_us),
                )
            )
            offsets = sorted(a.offset_us for a in src_anchors)
            mid = len(offsets) // 2
            if len(offsets) % 2 == 1:
                median_us = offsets[mid]
            else:
                median_us = (offsets[mid - 1] + offsets[mid]) // 2
            result[src] = SourceSkew(
                source_path=src,
                method="anchor_median",
                offset_us=median_us,
                anchors=src_anchors,
            )
        else:
            result[src] = SourceSkew(
                source_path=src,
                method="none",
                offset_us=0,
            )
    return result


def _compute_event_id(
    *,
    source_path: str,
    source_format: str,
    line_number: int,
    byte_offset: int,
    raw_timestamp: str | None,
    normalized_message: str,
) -> str:
    payload = {
        "byte_offset": byte_offset,
        "line_number": line_number,
        "normalized_message": normalized_message,
        "raw_timestamp": raw_timestamp,
        "source_format": source_format,
        "source_path": source_path,
    }
    return sha256_hex(canonical_json(payload))


def event_from_log_record(
    record: LogRecord,
    line_number: int,
    *,
    skew: SourceSkew,
    apply_skew: bool,
) -> TimelineEvent:
    """Convert a canonical ``LogRecord`` into a ``TimelineEvent``."""
    adjusted_utc = (
        _apply_offset_utc(
            record.normalized_utc_timestamp, skew.offset_us, strict=apply_skew
        )
        if record.normalized_utc_timestamp is not None
        else None
    )
    event_id = _compute_event_id(
        source_path=record.source_path,
        source_format=record.source_format,
        line_number=line_number,
        byte_offset=record.byte_offset,
        raw_timestamp=record.raw_timestamp,
        normalized_message=record.normalized_message,
    )
    return TimelineEvent(
        event_id=event_id,
        source_path=record.source_path,
        source_format=record.source_format,
        line_number=line_number,
        byte_offset=record.byte_offset,
        raw_timestamp=record.raw_timestamp,
        normalized_utc_timestamp=record.normalized_utc_timestamp,
        adjusted_utc_timestamp=adjusted_utc,
        precision=record.precision,
        clock_skew_offset_us=skew.offset_us,
        clock_skew_applied=apply_skew,
        normalized_message=record.normalized_message,
    )


def event_from_macb_record(
    record: MacbRecord,
    *,
    skew: SourceSkew,
    apply_skew: bool,
) -> TimelineEvent:
    """Convert a parsed plaso ``MacbRecord`` into a ``TimelineEvent``."""
    adjusted_utc = (
        _apply_offset_utc(
            record.normalized_utc_timestamp, skew.offset_us, strict=apply_skew
        )
        if record.normalized_utc_timestamp is not None
        else None
    )
    event_id = _compute_event_id(
        source_path=record.source_path,
        source_format=record.source_format,
        line_number=record.line_number,
        byte_offset=record.byte_offset,
        raw_timestamp=record.raw_timestamp,
        normalized_message=record.normalized_message,
    )
    return TimelineEvent(
        event_id=event_id,
        source_path=record.source_path,
        source_format=record.source_format,
        line_number=record.line_number,
        byte_offset=record.byte_offset,
        raw_timestamp=record.raw_timestamp,
        normalized_utc_timestamp=record.normalized_utc_timestamp,
        adjusted_utc_timestamp=adjusted_utc,
        precision=record.precision,
        clock_skew_offset_us=skew.offset_us,
        clock_skew_applied=apply_skew,
        normalized_message=record.normalized_message,
        macb=record.macb,
        event_type=record.event_type,
        host=record.host,
        user=record.user,
        filename=record.filename,
        inode=record.inode,
        plaso_source=record.plaso_source,
        plaso_sourcetype=record.plaso_sourcetype,
        notes=record.notes,
    )


def _event_sort_key(event: TimelineEvent) -> tuple[Any, ...]:
    sort_ts = event.sort_timestamp
    if sort_ts is not None:
        has_ts = 0
        ts_us = _datetime_to_epoch_us(_rfc3339_utc_to_datetime(sort_ts))
    else:
        has_ts = 1
        ts_us = 0
    return (
        has_ts,
        ts_us,
        event.source_path,
        event.byte_offset,
        event.line_number,
        event.event_id,
    )


def merge_and_sort_events(events: Sequence[TimelineEvent]) -> list[TimelineEvent]:
    """Return events sorted deterministically by UTC timestamp + explicit tie-breakers."""
    return sorted(events, key=_event_sort_key)


def build_timeline_metadata(
    events: Sequence[TimelineEvent],
    *,
    skew_map: dict[str, SourceSkew],
    apply_skew: bool,
) -> dict[str, Any]:
    """Build deterministic timeline metadata including explicit per-source skew offsets."""
    source_counts = dict(sorted(Counter(e.source_path for e in events).items()))
    format_counts = dict(sorted(Counter(e.source_format for e in events).items()))
    return {
        "clock_skew": {
            "algorithm": CLOCK_SKEW_ALGORITHM,
            "applied": apply_skew,
            "sign_convention": "adjusted_utc = normalized_utc + offset_seconds",
            "sources": {
                src: skew_map[src].to_dict() for src in sorted(skew_map.keys())
            },
        },
        "engine": {
            "name": ENGINE_NAME,
            "version": __version__,
        },
        "event_count": len(events),
        "format_counts": format_counts,
        "record_type": "metadata",
        "schema_version": TIMELINE_SCHEMA_VERSION,
        "sort_key": [
            "adjusted_utc_timestamp" if apply_skew else "normalized_utc_timestamp",
            "source_path",
            "byte_offset",
            "line_number",
            "event_id",
        ],
        "source_counts": source_counts,
    }


def serialize_timeline_jsonl(
    events: Sequence[TimelineEvent],
    metadata: dict[str, Any],
) -> str:
    """Serialize metadata row followed by sorted timeline event rows as canonical LF JSONL."""
    lines = [canonical_json(metadata)]
    lines.extend(canonical_json(ev.to_dict()) for ev in events)
    return "\n".join(lines) + "\n"


def sanitize_csv_cell(value: str, *, numeric: bool = False) -> str:
    """Neutralize spreadsheet formula injection while preserving valid numeric cells.

    Prefixes cells whose first character (or first non-whitespace character, including
    NBSP/Unicode spaces) is one of ``=``, ``+``, ``-``, ``@``, ``\\t``, ``\\r``, or
    ``\\n`` with a leading single quote ``'``. Strictly validated numeric cells (e.g.
    ``-300``, ``12.5``) are left intact so offsets and counts round-trip cleanly.
    """
    if not value:
        return value
    if numeric and _NUMERIC_CSV_RE.match(value):
        return value
    if value[0] in _FORMULA_TRIGGERS:
        return "'" + value
    stripped_leading = value.lstrip()
    if stripped_leading and stripped_leading[0] in _FORMULA_TRIGGERS:
        return "'" + value
    return value


def serialize_timeline_csv(events: Sequence[TimelineEvent]) -> str:
    """Serialize sorted timeline events to deterministic LF RFC 4180 CSV."""
    buf = io.StringIO()
    writer = csv.writer(
        buf,
        delimiter=",",
        quotechar='"',
        quoting=csv.QUOTE_MINIMAL,
        lineterminator="\n",
    )
    writer.writerow(TIMELINE_CSV_COLUMNS)
    for ev in events:
        row_values: dict[str, str] = {
            "schema_version": ev.schema_version,
            "event_id": ev.event_id,
            "sort_timestamp": ev.sort_timestamp or "",
            "normalized_utc_timestamp": ev.normalized_utc_timestamp or "",
            "adjusted_utc_timestamp": ev.adjusted_utc_timestamp or "",
            "raw_timestamp": ev.raw_timestamp or "",
            "precision": ev.precision,
            "clock_skew_offset_seconds": format_offset_seconds(ev.clock_skew_offset_us),
            "clock_skew_applied": "true" if ev.clock_skew_applied else "false",
            "source_path": ev.source_path,
            "source_format": ev.source_format,
            "line_number": str(ev.line_number),
            "byte_offset": str(ev.byte_offset),
            "macb": ev.macb or "",
            "event_type": ev.event_type or "",
            "host": ev.host or "",
            "user": ev.user or "",
            "filename": ev.filename or "",
            "normalized_message": ev.normalized_message,
        }
        writer.writerow(
            [
                sanitize_csv_cell(
                    row_values[col], numeric=(col in _NUMERIC_CSV_COLUMNS)
                )
                for col in TIMELINE_CSV_COLUMNS
            ]
        )
    return buf.getvalue()
