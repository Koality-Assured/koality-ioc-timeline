"""Multi-format log parser registry with deterministic auto-detection.

Supports JSON-lines (strict RFC 8259), logfmt, RFC 5424 syslog, RFC 3164 syslog,
CEF (line mode with escaped pipe handling), and LEEF 1.0/2.0 (line mode).
Unparseable lines always pass through as ``source_format = "unparsed"`` so data
is never dropped silently.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from ioc_timeline.envelope import canonical_json, strict_json_loads
from ioc_timeline.records import LogRecord, extract_timestamp, normalize_message

SUPPORTED_FORMATS: tuple[str, ...] = (
    "auto",
    "raw",
    "jsonl",
    "logfmt",
    "syslog",
    "cef",
    "leef",
)

MAX_JSON_DEPTH = 64

_EXACT_ISO_RE = re.compile(
    r"\A(\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}"
    r"(?:\.(\d{1,9}))?"
    r"(Z|z|[+-]\d{2}:?\d{2})?)\Z"
)

_LOGFMT_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.\-/@]*\Z")
_LOGFMT_BARE_FLAG_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_-]*\Z")

_SYSLOG_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
_SYSLOG_MAX_DAYS: dict[int, int] = {
    1: 31,
    2: 29,  # No year present in RFC 3164, so Feb 29 is permitted.
    3: 31,
    4: 30,
    5: 31,
    6: 30,
    7: 31,
    8: 31,
    9: 30,
    10: 31,
    11: 30,
    12: 31,
}

_RFC5424_HEADER_RE = re.compile(r"\A<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (.*)\Z")
_RFC3164_RE = re.compile(
    r"\A<(\d{1,3})>([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (\S+) (.*)\Z"
)
_OPTIONAL_HEADER_PREFIX_RE = re.compile(
    r"\A(?:(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|z|[+-]\d{2}:?\d{2})?)"
    r"|([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2})) \S+ (?=(?:CEF:0\||LEEF:[12]\.0\|))"
)
_CEF_EXT_KEY_RE = re.compile(r"\A[A-Za-z0-9_.-]+\Z")
_HEX_DELIM_RE = re.compile(r"\A0[xX]([0-9A-Fa-f]{2})\Z")


@dataclass(frozen=True)
class ParsedLine:
    """Result of parsing a single decoded log line."""

    source_format: str
    normalized_message: str
    raw_timestamp: str | None
    normalized_utc_timestamp: str | None
    precision: str


def _classify_precision(fractional: str | None) -> str:
    if not fractional:
        return "second"
    trimmed = fractional.rstrip("0")
    if not trimmed:
        return "second"
    if len(trimmed) <= 3:
        return "millisecond"
    return "microsecond"


def _parse_exact_iso_timestamp(
    value: str,
) -> tuple[str, str | None, str] | None:
    """Validate an exact ISO 8601 / RFC 3339 timestamp string.

    Returns ``(raw, utc_or_none, precision)`` if valid calendar date/time, else ``None``.
    Never invents a timezone for naive timestamps.
    """
    match = _EXACT_ISO_RE.match(value)
    if not match:
        return None
    raw_ts, fractional, tz_part = match.group(1), match.group(2), match.group(3)

    date_time_part = raw_ts[: -len(tz_part)] if tz_part is not None else raw_ts
    naive_iso = date_time_part.replace(" ", "T", 1).replace("t", "T", 1)
    if fractional and len(fractional) > 6:
        dot_idx = naive_iso.find(".")
        naive_iso = naive_iso[: dot_idx + 1] + fractional[:6]
    try:
        datetime.fromisoformat(naive_iso)
    except ValueError:
        return None

    precision = _classify_precision(fractional)
    if tz_part is None:
        return raw_ts, None, precision

    candidate = naive_iso
    if tz_part in ("Z", "z"):
        candidate += "+00:00"
    elif len(tz_part) == 5 and ":" not in tz_part:
        candidate += f"{tz_part[:3]}:{tz_part[3:]}"
    else:
        candidate += tz_part
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return raw_ts, None, precision

    try:
        utc_dt = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return raw_ts, None, precision
    base = (
        f"{utc_dt.year:04d}-{utc_dt.month:02d}-{utc_dt.day:02d}"
        f"T{utc_dt.hour:02d}:{utc_dt.minute:02d}:{utc_dt.second:02d}"
    )
    if utc_dt.microsecond:
        frac = f"{utc_dt.microsecond:06d}".rstrip("0")
        return raw_ts, f"{base}.{frac}Z", precision
    return raw_ts, f"{base}Z", precision


def _parse_field_timestamp(value: object) -> tuple[str | None, str | None, str]:
    """Parse a structured timestamp field without guessing year or timezone."""
    if value is None or isinstance(value, bool):
        return None, None, "none"
    if isinstance(value, (int, float)):
        return str(value), None, "none"
    if not isinstance(value, str):
        return None, None, "none"
    stripped = value.strip()
    if not stripped:
        return None, None, "none"
    iso = _parse_exact_iso_timestamp(stripped)
    if iso is not None:
        return iso
    if _validate_bsd_timestamp(stripped):
        return stripped, None, "second"
    return stripped, None, "none"


def _validate_bsd_timestamp(raw_ts: str) -> bool:
    """Validate an RFC 3164 ``Mmm dd hh:mm:ss`` timestamp (without inventing a year)."""
    if len(raw_ts) != 15:
        return False
    month_name = raw_ts[:3]
    month = _SYSLOG_MONTHS.get(month_name)
    if month is None or raw_ts[3] != " " or raw_ts[6] != " ":
        return False
    day_str = raw_ts[4:6].lstrip(" ")
    if not day_str.isdigit():
        return False
    day = int(day_str)
    if not (1 <= day <= _SYSLOG_MAX_DAYS[month]):
        return False
    time_part = raw_ts[7:15]
    if time_part[2] != ":" or time_part[5] != ":":
        return False
    hh, mm, ss = time_part[:2], time_part[3:5], time_part[6:8]
    if not (hh.isdigit() and mm.isdigit() and ss.isdigit()):
        return False
    return int(hh) <= 23 and int(mm) <= 59 and int(ss) <= 59


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Linear-time JSON nesting depth check ignoring braces/brackets inside strings."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "["):
            depth += 1
            if depth > max_depth:
                return False
        elif ch in ("}", "]"):
            depth -= 1
            if depth < 0:
                return False
    return not in_string and depth == 0


def parse_jsonl(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse a strict RFC 8259 JSON object log line."""
    del strict_auto
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None
    if not _check_json_depth(stripped):
        return None
    try:
        obj = strict_json_loads(stripped)
    except (ValueError, RecursionError, TypeError):
        return None
    if not isinstance(obj, dict):
        return None

    raw_ts: str | None = None
    utc_ts: str | None = None
    precision = "none"
    for key in ("timestamp", "ts", "time", "@timestamp"):
        if key in obj and obj[key] not in (None, ""):
            raw_ts, utc_ts, precision = _parse_field_timestamp(obj[key])
            if raw_ts is not None:
                break

    msg_value: str | None = None
    for key in ("msg", "message"):
        if key in obj and isinstance(obj[key], str):
            msg_value = normalize_message(obj[key])
            break
    if msg_value is None:
        msg_value = canonical_json(obj)

    return ParsedLine(
        source_format="jsonl",
        normalized_message=msg_value,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


def _lex_logfmt(line: str) -> list[tuple[str, str | None]] | None:
    """Strictly linear logfmt lexer returning ``(key, value_or_none_for_bare)`` pairs."""
    n = len(line)
    i = 0
    pairs: list[tuple[str, str | None]] = []
    while i < n:
        while i < n and line[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break

        key_start = i
        while i < n and ord(line[i]) > 0x20 and line[i] not in ("=", '"', "\\"):
            i += 1
        if i == key_start:
            return None
        key = line[key_start:i]

        if i >= n or line[i] in (" ", "\t"):
            pairs.append((key, None))
            continue

        if line[i] != "=":
            return None
        i += 1  # consume '='

        if i >= n or line[i] in (" ", "\t"):
            pairs.append((key, ""))
            continue

        if line[i] == '"':
            i += 1  # consume opening '"'
            buf: list[str] = []
            closed = False
            while i < n:
                ch = line[i]
                if ch == "\\":
                    if i + 1 >= n:
                        return None
                    nxt = line[i + 1]
                    if nxt == "n":
                        buf.append("\n")
                    elif nxt == "r":
                        buf.append("\r")
                    elif nxt == "t":
                        buf.append("\t")
                    else:
                        buf.append(nxt)
                    i += 2
                elif ch == '"':
                    i += 1
                    closed = True
                    break
                else:
                    buf.append(ch)
                    i += 1
            if not closed:
                return None
            if i < n and line[i] not in (" ", "\t"):
                return None
            pairs.append((key, "".join(buf)))
        else:
            val_start = i
            while i < n and line[i] not in (" ", "\t"):
                if line[i] == '"':
                    return None
                i += 1
            pairs.append((key, line[val_start:i]))

    return pairs if pairs else None


def parse_logfmt(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse a logfmt key=value line with quoted string escapes and bare keys."""
    pairs = _lex_logfmt(line)
    if not pairs:
        return None

    kv_pairs = [(k, v) for k, v in pairs if v is not None]
    bare_pairs = [k for k, v in pairs if v is None]
    if not kv_pairs:
        return None

    if strict_auto:
        if len(kv_pairs) < 2:
            return None
        if len(bare_pairs) > len(kv_pairs):
            return None
        if not all(_LOGFMT_KEY_RE.match(k) for k, _ in kv_pairs):
            return None
        if not all(_LOGFMT_BARE_FLAG_RE.match(k) for k in bare_pairs):
            return None
    else:
        if not all(_LOGFMT_KEY_RE.match(k) for k, _ in kv_pairs):
            return None

    fields: dict[str, str] = {}
    for k, v in pairs:
        if v is not None:
            fields[k] = v

    raw_ts: str | None = None
    utc_ts: str | None = None
    precision = "none"
    for key in ("ts", "time", "timestamp"):
        if key in fields and fields[key] != "":
            raw_ts, utc_ts, precision = _parse_field_timestamp(fields[key])
            if raw_ts is not None:
                break

    msg_value: str | None = None
    for key in ("msg", "message"):
        if key in fields:
            msg_value = normalize_message(fields[key])
            break
    if msg_value is None:
        msg_value = normalize_message(line)

    return ParsedLine(
        source_format="logfmt",
        normalized_message=msg_value,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


def _consume_rfc5424_structured_data(text: str) -> str | None:
    """Consume RFC 5424 STRUCTURED-DATA and return the trailing MSG (or ``None``)."""
    if text == "-":
        return ""
    if text.startswith("- "):
        return text[2:]
    if not text.startswith("["):
        return None

    n = len(text)
    i = 0
    while i < n and text[i] == "[":
        i += 1  # consume '['
        sd_id_start = i
        while i < n and text[i] not in (" ", "]"):
            i += 1
        if i == sd_id_start or i >= n:
            return None

        while i < n and text[i] == " ":
            i += 1
            param_start = i
            while i < n and text[i] not in ("=", " ", "]"):
                i += 1
            if i == param_start or i >= n or text[i] != "=":
                return None
            i += 1  # consume '='
            if i >= n or text[i] != '"':
                return None
            i += 1  # consume opening '"'
            closed = False
            while i < n:
                ch = text[i]
                if ch == "\\":
                    if i + 1 >= n:
                        return None
                    i += 2
                elif ch == '"':
                    i += 1
                    closed = True
                    break
                else:
                    i += 1
            if not closed:
                return None

        if i >= n or text[i] != "]":
            return None
        i += 1  # consume ']'

    if i == n:
        return ""
    if text[i] == " ":
        return text[i + 1 :]
    return None


def parse_syslog_rfc5424(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse an RFC 5424 syslog line."""
    del strict_auto
    match = _RFC5424_HEADER_RE.match(line)
    if not match:
        return None
    pri = int(match.group(1))
    if pri > 191:
        return None
    ts_token = match.group(2)
    remainder = match.group(7)

    if ts_token == "-":
        raw_ts: str | None = None
        utc_ts: str | None = None
        precision = "none"
    else:
        parsed_ts = _parse_exact_iso_timestamp(ts_token)
        if parsed_ts is None:
            return None
        raw_ts, utc_ts, precision = parsed_ts

    msg = _consume_rfc5424_structured_data(remainder)
    if msg is None:
        return None
    if msg.startswith("\ufeff"):
        msg = msg[1:]

    normalized = normalize_message(msg) if msg.strip() else normalize_message(line)
    return ParsedLine(
        source_format="syslog_rfc5424",
        normalized_message=normalized,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


def parse_syslog_rfc3164(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse an RFC 3164 syslog line without silently inventing a year."""
    del strict_auto
    match = _RFC3164_RE.match(line)
    if not match:
        return None
    pri = int(match.group(1))
    if pri > 191:
        return None
    raw_ts = match.group(2)
    if not _validate_bsd_timestamp(raw_ts):
        return None
    rest = match.group(4)

    msg = rest
    colon_idx = rest.find(": ")
    if colon_idx > 0 and " " not in rest[:colon_idx]:
        msg = rest[colon_idx + 2 :]
    elif rest.endswith(":") and " " not in rest[:-1]:
        msg = ""

    normalized = normalize_message(msg) if msg.strip() else normalize_message(line)
    return ParsedLine(
        source_format="syslog_rfc3164",
        normalized_message=normalized,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=None,
        precision="second",
    )


def parse_syslog(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse either RFC 5424 or RFC 3164 syslog."""
    return parse_syslog_rfc5424(line, strict_auto=strict_auto) or parse_syslog_rfc3164(
        line, strict_auto=strict_auto
    )


def _split_unescaped(text: str, delimiter: str, max_splits: int) -> list[str]:
    """Split ``text`` on unescaped ``delimiter`` up to ``max_splits`` times."""
    fields: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)
    splits = 0
    while i < n:
        ch = text[i]
        if splits < max_splits:
            if ch == "\\" and i + 1 < n and text[i + 1] in (delimiter, "\\"):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == delimiter:
                fields.append("".join(buf))
                buf = []
                splits += 1
                i += 1
                continue
        buf.append(ch)
        i += 1
    fields.append("".join(buf))
    return fields


def _strip_optional_prefix(
    line: str,
) -> tuple[str, tuple[str | None, str | None, str]]:
    """Strip an optional timestamp+host prefix before CEF/LEEF headers."""
    match = _OPTIONAL_HEADER_PREFIX_RE.match(line)
    if not match:
        return line, (None, None, "none")
    iso_ts, bsd_ts = match.group(1), match.group(2)
    body = line[match.end() :]
    if iso_ts is not None:
        parsed_ts = _parse_exact_iso_timestamp(iso_ts)
        if parsed_ts is not None:
            return body, parsed_ts
    elif bsd_ts is not None and _validate_bsd_timestamp(bsd_ts):
        return body, (bsd_ts, None, "second")
    return body, (None, None, "none")


def _parse_cef_extension(extension: str) -> dict[str, str]:
    """Best-effort CEF extension ``key=value`` parser supporting spaces in values."""
    if not extension.strip():
        return {}
    fields: dict[str, str] = {}
    key_spans: list[tuple[int, int, str]] = []
    i = 0
    n = len(extension)
    while i < n:
        while i < n and extension[i] in (" ", "\t"):
            i += 1
        if i >= n:
            break
        token_start = i
        eq_pos = -1
        while i < n and extension[i] not in (" ", "\t"):
            if extension[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if extension[i] == "=" and eq_pos == -1:
                eq_pos = i
            i += 1
        if eq_pos > token_start:
            candidate_key = extension[token_start:eq_pos]
            if _CEF_EXT_KEY_RE.match(candidate_key):
                key_spans.append((token_start, eq_pos + 1, candidate_key))

    for idx, (_, val_start, key) in enumerate(key_spans):
        val_end = key_spans[idx + 1][0] if idx + 1 < len(key_spans) else n
        raw_val = extension[val_start:val_end].rstrip(" \t")
        unescaped: list[str] = []
        j = 0
        m = len(raw_val)
        while j < m:
            if raw_val[j] == "\\" and j + 1 < m:
                nxt = raw_val[j + 1]
                if nxt == "n":
                    unescaped.append("\n")
                elif nxt == "r":
                    unescaped.append("\r")
                else:
                    unescaped.append(nxt)
                j += 2
            else:
                unescaped.append(raw_val[j])
                j += 1
        fields[key] = "".join(unescaped)
    return fields


def parse_cef(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse a CEF 0 line (best-effort extension parsing, escaped pipe handling)."""
    del strict_auto
    body, (raw_ts, utc_ts, precision) = _strip_optional_prefix(line)
    if not body.startswith("CEF:0|"):
        return None
    parts = _split_unescaped(body[6:], "|", max_splits=6)
    if len(parts) != 7:
        return None
    _vendor, _product, _version, _sig_id, name, _severity, extension = parts
    ext_fields = _parse_cef_extension(extension)

    if raw_ts is None:
        for ts_key in ("rt", "start", "end", "deviceReceiptTime", "receiptTime"):
            if ts_key in ext_fields and ext_fields[ts_key].strip():
                raw_ts, utc_ts, precision = _parse_field_timestamp(ext_fields[ts_key])
                if raw_ts is not None:
                    break

    if "msg" in ext_fields:
        msg = normalize_message(ext_fields["msg"])
    elif extension.strip():
        msg = normalize_message(f"{name} {extension}")
    else:
        msg = normalize_message(name) if name.strip() else normalize_message(line)

    return ParsedLine(
        source_format="cef",
        normalized_message=msg,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


def _decode_leef_delimiter(spec: str) -> str:
    if not spec:
        return "\t"
    hex_match = _HEX_DELIM_RE.match(spec)
    if hex_match:
        return chr(int(hex_match.group(1), 16))
    if len(spec) == 1:
        return spec
    return "\t"


def _parse_leef_attributes(attrs_text: str, delimiter: str) -> dict[str, str]:
    if not attrs_text:
        return {}
    fields: dict[str, str] = {}
    for segment in attrs_text.split(delimiter):
        if "=" not in segment:
            continue
        key, val = segment.split("=", 1)
        key = key.strip()
        if key:
            fields[key] = val
    return fields


def parse_leef(line: str, *, strict_auto: bool = False) -> ParsedLine | None:
    """Parse a LEEF 1.0 or LEEF 2.0 line (best-effort attribute parsing)."""
    del strict_auto
    body, (raw_ts, utc_ts, precision) = _strip_optional_prefix(line)
    if body.startswith("LEEF:1.0|"):
        parts = _split_unescaped(body[9:], "|", max_splits=4)
        if len(parts) < 4:
            return None
        delimiter = "\t"
        attrs_text = parts[4] if len(parts) == 5 else ""
    elif body.startswith("LEEF:2.0|"):
        parts = _split_unescaped(body[9:], "|", max_splits=5)
        if len(parts) < 5:
            return None
        delimiter = _decode_leef_delimiter(parts[4])
        attrs_text = parts[5] if len(parts) == 6 else ""
    else:
        return None

    attrs = _parse_leef_attributes(attrs_text, delimiter)
    if raw_ts is None:
        for ts_key in ("devTime", "timestamp", "ts"):
            if ts_key in attrs and attrs[ts_key].strip():
                raw_ts, utc_ts, precision = _parse_field_timestamp(attrs[ts_key])
                if raw_ts is not None:
                    break

    msg: str | None = None
    for msg_key in ("msg", "message"):
        if msg_key in attrs:
            msg = normalize_message(attrs[msg_key])
            break
    if msg is None:
        msg = normalize_message(line)

    return ParsedLine(
        source_format="leef",
        normalized_message=msg,
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


def _fallback_unparsed(line: str, source_format: str = "unparsed") -> ParsedLine:
    raw_ts, utc_ts, precision = extract_timestamp(line)
    return ParsedLine(
        source_format=source_format,
        normalized_message=normalize_message(line),
        raw_timestamp=raw_ts,
        normalized_utc_timestamp=utc_ts,
        precision=precision,
    )


ParserFn = Callable[..., ParsedLine | None]

PARSER_REGISTRY: dict[str, ParserFn] = {
    "jsonl": parse_jsonl,
    "cef": parse_cef,
    "leef": parse_leef,
    "syslog_rfc5424": parse_syslog_rfc5424,
    "syslog_rfc3164": parse_syslog_rfc3164,
    "logfmt": parse_logfmt,
}

_FORMAT_DISPATCH: dict[str, ParserFn] = {
    "jsonl": parse_jsonl,
    "logfmt": parse_logfmt,
    "syslog": parse_syslog,
    "cef": parse_cef,
    "leef": parse_leef,
}


def parse_line(raw_line: str, *, format_name: str = "auto") -> ParsedLine:
    """Parse a single decoded log line according to ``format_name``.

    When ``format_name == "raw"``, preserves Slice 0 behavior (``source_format = "raw"``).
    When ``format_name == "auto"``, tries registered parsers in deterministic order.
    Unparseable lines return ``source_format = "unparsed"`` without raising.
    """
    if format_name == "raw":
        return _fallback_unparsed(raw_line, source_format="raw")
    if format_name == "auto":
        for parser_fn in PARSER_REGISTRY.values():
            result = parser_fn(raw_line, strict_auto=True)
            if result is not None:
                return result
        return _fallback_unparsed(raw_line, source_format="unparsed")

    parser_fn = _FORMAT_DISPATCH.get(format_name)
    if parser_fn is None:
        raise ValueError(f"Unsupported format: {format_name!r}")
    result = parser_fn(raw_line, strict_auto=False)
    if result is not None:
        return result
    return _fallback_unparsed(raw_line, source_format="unparsed")


def parse_stream_bytes_with_format(
    data: bytes,
    source_path: str,
    *,
    format_name: str = "auto",
) -> list[tuple[int, LogRecord]]:
    """Parse raw UTF-8 byte stream using the parser registry with exact byte offsets."""
    from ioc_timeline.records import _decode_with_byte_offsets

    records: list[tuple[int, LogRecord]] = []
    offset = 0
    line_number = 0
    for raw_bytes in data.splitlines(keepends=True):
        line_number += 1
        stripped_bytes = raw_bytes.rstrip(b"\r\n")
        raw_line, char_byte_offsets = _decode_with_byte_offsets(stripped_bytes)
        parsed = parse_line(raw_line, format_name=format_name)
        record = LogRecord(
            raw_line=raw_line,
            normalized_message=parsed.normalized_message,
            source_format=parsed.source_format,
            source_path=source_path,
            byte_offset=offset,
            raw_timestamp=parsed.raw_timestamp,
            normalized_utc_timestamp=parsed.normalized_utc_timestamp,
            precision=parsed.precision,
            char_byte_offsets=char_byte_offsets,
        )
        records.append((line_number, record))
        offset += len(raw_bytes)
    return records
