"""Canonical LogRecord schema, timestamp normalization, and streaming line parsing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ioc_timeline import RECORD_SCHEMA_VERSION

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_TIMESTAMP_RE = re.compile(
    r"(?<!\d)(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}"
    r"(?:\.(\d{1,9}))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?)(?!\d)"
)


@dataclass(frozen=True)
class LogRecord:
    """Canonical normalized log record emitted by Slice 0."""

    raw_line: str
    normalized_message: str
    source_format: str
    source_path: str
    byte_offset: int
    raw_timestamp: str | None
    normalized_utc_timestamp: str | None
    precision: str
    schema_version: str = RECORD_SCHEMA_VERSION
    char_byte_offsets: tuple[int, ...] | None = None

    def char_to_stream_byte_offset(self, char_index: int) -> int:
        """Convert a character index within ``raw_line`` to an exact raw stream byte offset."""
        if self.char_byte_offsets is not None:
            return self.byte_offset + self.char_byte_offsets[char_index]
        return self.byte_offset + len(self.raw_line[:char_index].encode("utf-8"))

    def to_dict(self) -> dict[str, Any]:
        """Serialize record fields to a deterministic JSON-compatible dict."""
        return {
            "byte_offset": self.byte_offset,
            "normalized_message": self.normalized_message,
            "normalized_utc_timestamp": self.normalized_utc_timestamp,
            "precision": self.precision,
            "raw_line": self.raw_line,
            "raw_timestamp": self.raw_timestamp,
            "schema_version": self.schema_version,
            "source_format": self.source_format,
            "source_path": self.source_path,
        }


def _decode_with_byte_offsets(raw_bytes: bytes) -> tuple[str, tuple[int, ...] | None]:
    """Decode bytes as UTF-8 (replace) while tracking exact raw byte offsets per char.

    Valid UTF-8 takes the fast path returning ``None`` for the offset table. When
    invalid bytes are present, each U+FFFD replacement char maps to its actual raw
    byte offset rather than expanding by +2 bytes during re-encoding.
    """
    try:
        return raw_bytes.decode("utf-8", errors="strict"), None
    except UnicodeDecodeError:
        pass

    text_parts: list[str] = []
    offsets: list[int] = []
    pos = 0
    total = len(raw_bytes)
    while pos < total:
        try:
            valid = raw_bytes[pos:].decode("utf-8", errors="strict")
            for ch in valid:
                offsets.append(pos)
                text_parts.append(ch)
                pos += len(ch.encode("utf-8"))
            break
        except UnicodeDecodeError as exc:
            if exc.start > 0:
                valid = raw_bytes[pos : pos + exc.start].decode("utf-8")
                for ch in valid:
                    offsets.append(pos)
                    text_parts.append(ch)
                    pos += len(ch.encode("utf-8"))
            offsets.append(pos)
            text_parts.append("\ufffd")
            pos += max(1, exc.end - exc.start)
    offsets.append(total)
    return "".join(text_parts), tuple(offsets)


def _classify_precision(fractional: str | None) -> str:
    """Classify timestamp precision from its fractional-second digits."""
    if not fractional:
        return "second"
    trimmed = fractional.rstrip("0")
    if not trimmed:
        return "second"
    if len(trimmed) <= 3:
        return "millisecond"
    return "microsecond"


def _normalize_iso_timestamp(
    raw_ts: str, fractional: str | None, tz_part: str | None
) -> tuple[str | None, str]:
    """Validate and optionally UTC-normalize an ISO 8601 / RFC 3339 timestamp.

    Never guesses a timezone for naive timestamps: when ``tz_part`` is absent,
    ``normalized_utc_timestamp`` is ``None`` while ``raw_timestamp`` and precision
    are still preserved.
    """
    precision = _classify_precision(fractional)
    if tz_part is None:
        return None, precision

    candidate = raw_ts.replace(" ", "T", 1).replace("t", "T", 1)
    if tz_part in ("Z", "z"):
        candidate = candidate[:-1] + "+00:00"
    elif len(tz_part) == 5 and ":" not in tz_part:
        candidate = candidate[:-5] + f"{tz_part[:3]}:{tz_part[3:]}"

    if fractional and len(fractional) > 6:
        dot_idx = candidate.find(".")
        tz_idx = len(candidate) - 6
        candidate = candidate[: dot_idx + 1] + fractional[:6] + candidate[tz_idx:]

    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None, "none"

    if parsed.tzinfo is None:
        return None, precision

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None, precision
    base = (
        f"{utc_dt.year:04d}-{utc_dt.month:02d}-{utc_dt.day:02d}"
        f"T{utc_dt.hour:02d}:{utc_dt.minute:02d}:{utc_dt.second:02d}"
    )
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z", precision
    return f"{base}Z", precision


def extract_timestamp(line: str) -> tuple[str | None, str | None, str]:
    """Extract the first valid ISO 8601 / RFC 3339 timestamp from a log line."""
    for match in _TIMESTAMP_RE.finditer(line):
        raw_ts = match.group(1)
        fractional = match.group(2)
        tz_part = match.group(3)
        # Validate calendar date/time even when naive
        date_time_part = raw_ts
        if tz_part is not None:
            date_time_part = raw_ts[: -len(tz_part)]
        naive_iso = date_time_part.replace(" ", "T", 1).replace("t", "T", 1)
        if fractional and len(fractional) > 6:
            dot_idx = naive_iso.find(".")
            naive_iso = naive_iso[: dot_idx + 1] + fractional[:6]
        try:
            datetime.fromisoformat(naive_iso)
        except ValueError:
            continue

        normalized_utc, precision = _normalize_iso_timestamp(
            raw_ts, fractional, tz_part
        )
        return raw_ts, normalized_utc, precision
    return None, None, "none"


def normalize_message(raw_line: str) -> str:
    """Normalize control characters and collapse whitespace runs to a single line."""
    cleaned = _CONTROL_CHAR_RE.sub(" ", raw_line)
    return " ".join(cleaned.split())


def parse_stream_bytes(data: bytes, source_path: str) -> list[tuple[int, LogRecord]]:
    """Parse raw UTF-8 byte stream into ``(line_number, LogRecord)`` pairs.

    Byte offsets are exact positions from byte 0 of the input stream, handling both
    LF and CRLF line terminators without altering ``raw_line`` content.
    """
    records: list[tuple[int, LogRecord]] = []
    offset = 0
    line_number = 0
    for raw_bytes in data.splitlines(keepends=True):
        line_number += 1
        stripped_bytes = raw_bytes.rstrip(b"\r\n")
        raw_line, char_byte_offsets = _decode_with_byte_offsets(stripped_bytes)
        raw_ts, utc_ts, precision = extract_timestamp(raw_line)
        record = LogRecord(
            raw_line=raw_line,
            normalized_message=normalize_message(raw_line),
            source_format="raw",
            source_path=source_path,
            byte_offset=offset,
            raw_timestamp=raw_ts,
            normalized_utc_timestamp=utc_ts,
            precision=precision,
            char_byte_offsets=char_byte_offsets,
        )
        records.append((line_number, record))
        offset += len(raw_bytes)
    return records
