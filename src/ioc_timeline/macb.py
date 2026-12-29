"""Hardened parsers for plaso ``l2tcsv`` (17-column CSV) and TLN (5-column pipe)."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

L2TCSV_COLUMNS: tuple[str, ...] = (
    "date",
    "time",
    "timezone",
    "MACB",
    "source",
    "sourcetype",
    "type",
    "user",
    "host",
    "short",
    "desc",
    "version",
    "filename",
    "inode",
    "notes",
    "format",
    "extra",
)
TLN_COLUMN_COUNT = 5

MAX_CSV_FIELD_SIZE = 65_536  # 64 KiB
MAX_CSV_ROWS = 1_000_000
MAX_EPOCH_DIGITS = 19
# Plausible Unix epoch bounds for auto-detection only: [1990-01-01Z, 2100-01-01Z).
_AUTO_TLN_MIN_EPOCH = 631_152_000
_AUTO_TLN_MAX_EPOCH = 4_102_444_800
_AUTO_TLN_SAMPLE_LINES = 200

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)
_L2TCSV_HEADER_LINE = ",".join(L2TCSV_COLUMNS)

_DATE_MDY_RE = re.compile(r"\A([0-9]{2})/([0-9]{2})/([0-9]{4})\Z")
_DATE_YMD_RE = re.compile(r"\A([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_TIME_RE = re.compile(r"\A([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?\Z")
_TZ_FIXED_RE = re.compile(r"\A(?:(?:UTC|GMT))?([+-])([0-9]{2}):?([0-9]{2})\Z")
_MACB_RE = re.compile(r"\A[MACB.\-]{4}\Z")
_TLN_EPOCH_RE = re.compile(r"\A-?[0-9]+\Z")
_CONTROL_COLLAPSE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class MacbParseError(ValueError):
    """Raised when an ``l2tcsv`` or ``tln`` file violates format or safety rules."""


@dataclass(frozen=True)
class MacbRecord:
    """Normalized filesystem/plaso event parsed from ``l2tcsv`` or ``tln``."""

    source_format: str
    source_path: str
    line_number: int
    byte_offset: int
    raw_timestamp: str | None
    normalized_utc_timestamp: str | None
    precision: str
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


def validate_safe_text(
    text: str,
    *,
    label: str,
    allow_tab: bool = False,
    allow_newline: bool = False,
) -> None:
    """Reject Unicode Cc/Cf/Cs and U+2028/U+2029 before any stripping."""
    for ch in text:
        code = ord(ch)
        if allow_tab and code == 0x09:
            continue
        if allow_newline and code == 0x0A:
            continue
        if code in (0x2028, 0x2029):
            raise MacbParseError(
                f"{label} contains forbidden line/paragraph separator U+{code:04X}"
            )
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            raise MacbParseError(
                f"{label} contains forbidden Unicode char U+{code:04X} ({cat})"
            )


def _collapse_ws(text: str) -> str:
    cleaned = _CONTROL_COLLAPSE_RE.sub(" ", text)
    return " ".join(cleaned.split())


def _format_utc(dt: datetime, precision: str) -> str:
    del precision
    base = (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}"
        f"T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
    )
    if dt.microsecond:
        frac = f"{dt.microsecond:06d}".rstrip("0")
        return f"{base}.{frac}Z"
    return f"{base}Z"


def _classify_precision(fractional: str | None) -> str:
    if not fractional:
        return "second"
    trimmed = fractional.rstrip("0")
    if not trimmed:
        return "second"
    if len(trimmed) <= 3:
        return "millisecond"
    return "microsecond"


def _validate_raw_macb_bytes(data: bytes, source_path: str) -> str:
    """Reject NUL bytes, bare CR bytes, and invalid UTF-8 before parsing."""
    if b"\x00" in data:
        raise MacbParseError(f"{source_path}: input contains forbidden NUL byte")
    # Reject any '\r' not immediately followed by '\n' (including trailing '\r').
    idx = data.find(b"\r")
    while idx != -1:
        if idx + 1 >= len(data) or data[idx + 1 : idx + 2] != b"\n":
            raise MacbParseError(
                f"{source_path}: input contains forbidden bare CR byte at offset {idx}"
            )
        idx = data.find(b"\r", idx + 2)
    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise MacbParseError(f"{source_path}: input is not valid UTF-8: {exc}") from exc


def _parse_fixed_tz(tz_raw: str) -> timezone | None:
    """Parse UTC/GMT or explicit fixed numeric timezone offset.

    Returns ``None`` for ambiguous/named zones (e.g. ``EST``, ``America/New_York``)
    so we never guess DST rules or depend on host tzdata.
    """
    if not tz_raw:
        return None
    upper = tz_raw.upper()
    if upper in ("UTC", "GMT", "Z"):
        return timezone.utc
    match = _TZ_FIXED_RE.match(upper)
    if not match:
        return None
    sign = 1 if match.group(1) == "+" else -1
    hours = int(match.group(2))
    minutes = int(match.group(3))
    if hours > 23 or minutes > 59:
        return None
    return timezone(timedelta(hours=sign * hours, minutes=sign * minutes))


def _parse_l2tcsv_timestamp(
    date_str: str,
    time_str: str,
    tz_str: str,
    *,
    source_path: str,
    line_number: int,
) -> tuple[str | None, str | None, str]:
    """Parse ``l2tcsv`` date/time/timezone fields while retaining raw verbatim."""
    raw_parts = [p for p in (date_str, time_str, tz_str) if p != ""]
    raw_ts = " ".join(raw_parts) if raw_parts else None
    if not date_str or not time_str:
        return raw_ts, None, "none"

    mdy = _DATE_MDY_RE.match(date_str)
    ymd = _DATE_YMD_RE.match(date_str)
    if mdy:
        month, day, year = int(mdy.group(1)), int(mdy.group(2)), int(mdy.group(3))
    elif ymd:
        year, month, day = int(ymd.group(1)), int(ymd.group(2)), int(ymd.group(3))
    else:
        raise MacbParseError(
            f"{source_path}:{line_number}: invalid l2tcsv date {date_str!r}"
        )

    tmatch = _TIME_RE.match(time_str)
    if not tmatch:
        raise MacbParseError(
            f"{source_path}:{line_number}: invalid l2tcsv time {time_str!r}"
        )
    hour = int(tmatch.group(1))
    minute = int(tmatch.group(2))
    second = int(tmatch.group(3))
    fractional = tmatch.group(4)
    microsecond = int(fractional[:6].ljust(6, "0")) if fractional else 0
    precision = _classify_precision(fractional)

    try:
        naive = datetime(year, month, day, hour, minute, second, microsecond)
    except ValueError as exc:
        raise MacbParseError(
            f"{source_path}:{line_number}: invalid calendar timestamp {raw_ts!r}: {exc}"
        ) from exc

    tzinfo = _parse_fixed_tz(tz_str)
    if tzinfo is None:
        return raw_ts, None, precision

    aware = naive.replace(tzinfo=tzinfo)
    try:
        utc_dt = aware.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return raw_ts, None, precision
    return raw_ts, _format_utc(utc_dt, precision), precision


def _parse_bounded_csv_rows(
    text: str,
    *,
    source_path: str,
    expected_columns: int,
    max_field_size: int = MAX_CSV_FIELD_SIZE,
    max_rows: int = MAX_CSV_ROWS,
) -> list[tuple[int, int, list[str]]]:
    """Linear-time bounded RFC 4180 CSV reader tracking exact UTF-8 byte offsets.

    Returns ``(line_number, byte_offset, fields)`` tuples without mutating Python's
    global ``csv.field_size_limit``.
    """
    rows: list[tuple[int, int, list[str]]] = []
    n = len(text)
    pos = 0
    byte_offset = 0
    line_number = 1

    while pos < n:
        row_start_byte = byte_offset
        row_start_line = line_number
        fields: list[str] = []
        field_buf: list[str] = []
        field_len = 0
        in_quotes = False
        field_started = False
        closed_quote = False

        while pos < n:
            ch = text[pos]
            if in_quotes:
                if ch == '"':
                    if pos + 1 < n and text[pos + 1] == '"':
                        field_buf.append('"')
                        field_len += 1
                        if field_len > max_field_size:
                            raise MacbParseError(
                                f"{source_path}:{row_start_line}: CSV field exceeds "
                                f"max size ({max_field_size} chars)"
                            )
                        pos += 2
                        byte_offset += 2
                        continue
                    in_quotes = False
                    closed_quote = True
                    pos += 1
                    byte_offset += 1
                    continue
                if ch == "\r":
                    if pos + 1 < n and text[pos + 1] == "\n":
                        line_number += 1
                        pos += 2
                        byte_offset += 2
                        field_buf.append("\n")
                        field_len += 1
                    else:
                        raise MacbParseError(
                            f"{source_path}:{line_number}: forbidden bare CR inside CSV field"
                        )
                elif ch == "\n":
                    line_number += 1
                    pos += 1
                    byte_offset += 1
                    field_buf.append("\n")
                    field_len += 1
                else:
                    field_buf.append(ch)
                    field_len += 1
                    pos += 1
                    byte_offset += len(ch.encode("utf-8"))
                if field_len > max_field_size:
                    raise MacbParseError(
                        f"{source_path}:{row_start_line}: CSV field exceeds "
                        f"max size ({max_field_size} chars)"
                    )
            else:
                if ch == '"':
                    if field_started or closed_quote:
                        raise MacbParseError(
                            f"{source_path}:{row_start_line}: unexpected quote in CSV field"
                        )
                    in_quotes = True
                    field_started = True
                    pos += 1
                    byte_offset += 1
                elif ch == ",":
                    fields.append("".join(field_buf))
                    field_buf = []
                    field_len = 0
                    field_started = False
                    closed_quote = False
                    pos += 1
                    byte_offset += 1
                elif ch == "\r":
                    if pos + 1 < n and text[pos + 1] == "\n":
                        pos += 2
                        byte_offset += 2
                        line_number += 1
                        break
                    raise MacbParseError(
                        f"{source_path}:{line_number}: forbidden bare CR in CSV row"
                    )
                elif ch == "\n":
                    pos += 1
                    byte_offset += 1
                    line_number += 1
                    break
                else:
                    if closed_quote:
                        raise MacbParseError(
                            f"{source_path}:{row_start_line}: unexpected character "
                            f"{ch!r} after closing quote in CSV field"
                        )
                    field_buf.append(ch)
                    field_len += 1
                    field_started = True
                    if field_len > max_field_size:
                        raise MacbParseError(
                            f"{source_path}:{row_start_line}: CSV field exceeds "
                            f"max size ({max_field_size} chars)"
                        )
                    pos += 1
                    byte_offset += len(ch.encode("utf-8"))

        if in_quotes:
            raise MacbParseError(
                f"{source_path}:{row_start_line}: unclosed quoted CSV field"
            )

        fields.append("".join(field_buf))
        if len(fields) != expected_columns:
            raise MacbParseError(
                f"{source_path}:{row_start_line}: expected {expected_columns} CSV "
                f"columns, got {len(fields)}"
            )
        rows.append((row_start_line, row_start_byte, fields))
        if len(rows) > max_rows + 1:  # +1 allows header row in l2tcsv
            raise MacbParseError(
                f"{source_path}: CSV row count exceeds limit ({max_rows})"
            )

    return rows


def _is_plausible_auto_tln_line(line: str) -> bool:
    """Return True if ``line`` looks like a 5-column TLN row with a plausible epoch."""
    parts = line.split("|", 4)
    if len(parts) != TLN_COLUMN_COUNT:
        return False
    epoch_token = parts[0]
    if epoch_token.startswith("-") or not _TLN_EPOCH_RE.match(epoch_token):
        return False
    if len(epoch_token) not in (9, 10):
        return False
    epoch_val = int(epoch_token)
    return _AUTO_TLN_MIN_EPOCH <= epoch_val < _AUTO_TLN_MAX_EPOCH


def detect_macb_format(data: bytes) -> str | None:
    """Detect whether raw bytes represent plaso ``l2tcsv`` or ``tln``, else ``None``.

    For ``tln`` auto-detection, requires plausible Unix epoch bounds (1990–2100 UTC)
    and verifies sampled non-empty lines match the 5-column TLN shape so generic
    pipe-delimited logs (e.g. ``200|GET|/api|192.0.2.1|ok``) are not misclassified.
    Explicit ``--tln`` parsing accepts the full UTC datetime range including negative epochs.
    """
    if not data or b"\x00" in data:
        return None
    first_line_bytes = data.split(b"\n", 1)[0]
    if first_line_bytes.endswith(b"\r"):
        first_line_bytes = first_line_bytes[:-1]
    if b"\r" in first_line_bytes:
        return None
    try:
        first_line = first_line_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if first_line == _L2TCSV_HEADER_LINE:
        return "l2tcsv"
    if not _is_plausible_auto_tln_line(first_line):
        return None

    sampled = 0
    for raw_line_bytes in data.splitlines():
        if not raw_line_bytes:
            continue
        if b"\r" in raw_line_bytes:
            return None
        try:
            line = raw_line_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return None
        if not _is_plausible_auto_tln_line(line):
            return None
        sampled += 1
        if sampled >= _AUTO_TLN_SAMPLE_LINES:
            break
    return "tln" if sampled > 0 else None


def parse_l2tcsv_bytes(
    data: bytes,
    source_path: str,
    *,
    max_field_size: int = MAX_CSV_FIELD_SIZE,
    max_rows: int = MAX_CSV_ROWS,
) -> list[MacbRecord]:
    """Parse plaso 17-column ``l2tcsv`` CSV bytes into normalized ``MacbRecord`` items."""
    text = _validate_raw_macb_bytes(data, source_path)
    if not text:
        return []

    raw_rows = _parse_bounded_csv_rows(
        text,
        source_path=source_path,
        expected_columns=len(L2TCSV_COLUMNS),
        max_field_size=max_field_size,
        max_rows=max_rows,
    )
    if not raw_rows:
        return []

    header_line, _, header_fields = raw_rows[0]
    for col_val in header_fields:
        validate_safe_text(
            col_val,
            label=f"{source_path}:{header_line} header",
            allow_tab=False,
        )
    if tuple(header_fields) != L2TCSV_COLUMNS:
        raise MacbParseError(
            f"{source_path}:{header_line}: invalid l2tcsv header; expected "
            f"{_L2TCSV_HEADER_LINE!r}"
        )

    data_rows = raw_rows[1:]
    if len(data_rows) > max_rows:
        raise MacbParseError(
            f"{source_path}: l2tcsv data row count exceeds limit ({max_rows})"
        )

    records: list[MacbRecord] = []
    for line_number, byte_offset, fields in data_rows:
        row_map = dict(zip(L2TCSV_COLUMNS, fields))
        for col_name, col_val in row_map.items():
            # Allow horizontal tab and quoted LF only inside descriptive free-text columns.
            allow_free_text = col_name in ("short", "desc", "notes", "extra")
            validate_safe_text(
                col_val,
                label=f"{source_path}:{line_number} column {col_name!r}",
                allow_tab=allow_free_text,
                allow_newline=allow_free_text,
            )

        macb_val = row_map["MACB"]
        if macb_val and not _MACB_RE.match(macb_val):
            raise MacbParseError(
                f"{source_path}:{line_number}: invalid MACB value {macb_val!r}"
            )

        raw_ts, utc_ts, precision = _parse_l2tcsv_timestamp(
            row_map["date"],
            row_map["time"],
            row_map["timezone"],
            source_path=source_path,
            line_number=line_number,
        )

        msg_source = row_map["desc"] if row_map["desc"] else row_map["short"]
        normalized_msg = _collapse_ws(msg_source)

        records.append(
            MacbRecord(
                source_format="l2tcsv",
                source_path=source_path,
                line_number=line_number,
                byte_offset=byte_offset,
                raw_timestamp=raw_ts,
                normalized_utc_timestamp=utc_ts,
                precision=precision,
                normalized_message=normalized_msg,
                macb=macb_val or None,
                event_type=row_map["type"] or None,
                host=row_map["host"] or None,
                user=row_map["user"] or None,
                filename=row_map["filename"] or None,
                inode=row_map["inode"] or None,
                plaso_source=row_map["source"] or None,
                plaso_sourcetype=row_map["sourcetype"] or None,
                notes=_collapse_ws(row_map["notes"]) if row_map["notes"] else None,
            )
        )
    return records


def parse_tln_bytes(
    data: bytes,
    source_path: str,
    *,
    max_field_size: int = MAX_CSV_FIELD_SIZE,
    max_rows: int = MAX_CSV_ROWS,
) -> list[MacbRecord]:
    """Parse headerless 5-column pipe-delimited TLN bytes into ``MacbRecord`` items."""
    text = _validate_raw_macb_bytes(data, source_path)
    if not text:
        return []

    records: list[MacbRecord] = []
    byte_offset = 0
    line_number = 0
    for raw_line_bytes in data.splitlines(keepends=True):
        line_number += 1
        row_offset = byte_offset
        byte_offset += len(raw_line_bytes)

        if raw_line_bytes.endswith(b"\r\n"):
            stripped_bytes = raw_line_bytes[:-2]
        elif raw_line_bytes.endswith(b"\n"):
            stripped_bytes = raw_line_bytes[:-1]
        else:
            stripped_bytes = raw_line_bytes

        line = stripped_bytes.decode("utf-8", errors="strict")
        if line == "":
            raise MacbParseError(
                f"{source_path}:{line_number}: unexpected empty TLN row"
            )

        # Split into at most 5 fields so descriptions containing '|' remain intact.
        fields = line.split("|", 4)
        if len(fields) != TLN_COLUMN_COUNT:
            raise MacbParseError(
                f"{source_path}:{line_number}: expected {TLN_COLUMN_COUNT} "
                f"pipe-delimited TLN columns, got {len(fields)}"
            )

        for idx, val in enumerate(fields):
            if len(val) > max_field_size:
                raise MacbParseError(
                    f"{source_path}:{line_number}: TLN field {idx} exceeds "
                    f"max size ({max_field_size} chars)"
                )
            validate_safe_text(
                val,
                label=f"{source_path}:{line_number} TLN field {idx}",
                allow_tab=(idx == 4),
            )

        if len(records) >= max_rows:
            raise MacbParseError(
                f"{source_path}: TLN row count exceeds limit ({max_rows})"
            )

        epoch_raw, plaso_src, host, user, description = fields
        if not _TLN_EPOCH_RE.match(epoch_raw):
            raise MacbParseError(
                f"{source_path}:{line_number}: invalid TLN epoch timestamp {epoch_raw!r}"
            )
        digits_only = epoch_raw.lstrip("-")
        if len(digits_only) > MAX_EPOCH_DIGITS:
            raise MacbParseError(
                f"{source_path}:{line_number}: TLN epoch timestamp overflows integer bounds: {epoch_raw!r}"
            )
        try:
            epoch_int = int(epoch_raw)
            utc_dt = _EPOCH_UTC + timedelta(seconds=epoch_int)
        except (ValueError, OverflowError) as exc:
            raise MacbParseError(
                f"{source_path}:{line_number}: TLN epoch timestamp out of UTC range: {epoch_raw!r}"
            ) from exc

        records.append(
            MacbRecord(
                source_format="tln",
                source_path=source_path,
                line_number=line_number,
                byte_offset=row_offset,
                raw_timestamp=epoch_raw,
                normalized_utc_timestamp=_format_utc(utc_dt, "second"),
                precision="second",
                normalized_message=_collapse_ws(description),
                macb=None,
                event_type=None,
                host=host or None,
                user=user or None,
                filename=None,
                inode=None,
                plaso_source=plaso_src or None,
                plaso_sourcetype=None,
                notes=None,
            )
        )
    return records
