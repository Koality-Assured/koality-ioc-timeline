"""Deterministic IOC extractor (IPv4, IPv6, domain, MD5, SHA-1, SHA-256, URL, user-agent).

Zero network calls, zero LLM calls, and strictly linear token scanners to avoid
catastrophic regex backtracking (ReDoS).
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ioc_timeline.pack import DEFAULT_CONTEXT_SPAN, SUPPORTED_IOC_TYPES

if TYPE_CHECKING:
    from ioc_timeline.pack import RulePack

from ioc_timeline.records import LogRecord

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}
_ALL_IOC_TYPES = frozenset(SUPPORTED_IOC_TYPES)

MAX_URL_LENGTH = 2048
MAX_UA_LENGTH = 512
MIN_UA_LENGTH = 3

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_HASH_TOKEN_RE = re.compile(r"[0-9A-Za-z]+")
_IPV6_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]+")
_IPV4_TOKEN_RE = re.compile(r"\d+(?:\.\d+){3}")
_DOMAIN_TOKEN_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_URL_SCHEME_RE = re.compile(r"(?:https?|ftp)://", re.IGNORECASE)
_URL_STOP_CHARS = frozenset(" \t\r\n<>\"'{}|\\^`")
_URL_TRAILING_PUNCT = frozenset(".,;:!?")
_SUPPORTED_URL_SCHEMES = frozenset({"http", "https", "ftp"})

# Strict explicit User-Agent key labels (case-insensitive) to keep precision high.
_UA_EXPLICIT_KEYS = frozenset(
    {
        "user_agent",
        "user-agent",
        "useragent",
        "http_user_agent",
        "httpuseragent",
        "requestclientapplication",
        "client_ua",
        "request_user_agent",
    }
)
_UA_SHORT_KEYS = frozenset({"ua"})
_UA_KEY_RE = re.compile(
    r"(?:user[_-]?agent|http_?user_?agent|requestclientapplication|client_ua|request_user_agent|ua)",
    re.IGNORECASE,
)
_UA_PRODUCT_RE = re.compile(
    r"\A[A-Za-z][A-Za-z0-9._-]{1,63}/[0-9A-Za-z][0-9A-Za-z._-]{0,31}(?:\s|\(|$|\Z)"
)
_UA_KNOWN_PREFIXES = (
    "mozilla/",
    "curl/",
    "wget/",
    "python-requests/",
    "python-urllib/",
    "go-http-client/",
    "okhttp/",
    "java/",
    "axios/",
    "node-fetch/",
    "libwww-perl/",
    "powershell/",
    "winhttp/",
    "bits/",
)
_UA_PLACEHOLDERS = frozenset({"-", "null", "none", "unknown", "n/a"})
_UA_QUOTED_SCAN_RE = re.compile(r'"')

# Explicit log key labels permitted immediately before ':' when adjacent to an IPv6 token
# (e.g. 'src:2001:db8::1', 'ipv6:2001:db8::1'). Unknown prefixes like 'z200:db8::1' are rejected.
_IPV6_KEY_LABELS = frozenset(
    {
        "addr",
        "address",
        "client",
        "client_ip",
        "dest",
        "dst",
        "dst_ip",
        "from",
        "host",
        "iface",
        "ip",
        "ipv6",
        "node",
        "peer",
        "remote",
        "remote_addr",
        "source",
        "src",
        "src_ip",
        "target",
        "to",
    }
)

# Conservative set of unambiguous non-domain file extensions rejected as bare domains.
# Real gTLDs/ccTLDs such as .io, .app, .dev, .zip, .md, .sh are intentionally excluded.
_IGNORED_FILE_EXTENSIONS = frozenset(
    {
        "bak",
        "bat",
        "bin",
        "bz2",
        "cfg",
        "conf",
        "cpp",
        "crt",
        "csr",
        "css",
        "csv",
        "db",
        "diff",
        "dll",
        "dylib",
        "exe",
        "gz",
        "html",
        "ini",
        "java",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsonl",
        "key",
        "lock",
        "log",
        "patch",
        "pdf",
        "pem",
        "pid",
        "png",
        "ps1",
        "pyc",
        "sarif",
        "so",
        "sql",
        "sqlite",
        "svg",
        "tar",
        "tmp",
        "toml",
        "ts",
        "tsv",
        "txt",
        "whl",
        "xml",
        "xz",
        "yaml",
        "yml",
    }
)


@dataclass(frozen=True)
class IOCMatch:
    """A single extracted IOC occurrence with exact source lineage."""

    ioc_type: str
    value: str
    start_char: int
    end_char: int
    byte_offset: int
    line_number: int
    start_column: int
    record: LogRecord
    context: str = ""


def _overlaps(span: tuple[int, int], claimed: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < c_end and end > c_start for c_start, c_end in claimed)


def _is_alnum_ascii(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def _extract_context(line: str, start: int, end: int, span_chars: int) -> str:
    """Return a bounded, single-line context snippet around ``line[start:end]``."""
    ctx_start = max(0, start - span_chars)
    ctx_end = min(len(line), end + span_chars)
    snippet = line[ctx_start:ctx_end]
    return _CONTROL_CHAR_RE.sub(" ", snippet)


def _is_valid_domain_label(label: str) -> bool:
    if not (1 <= len(label) <= 63):
        return False
    if not _is_alnum_ascii(label[0]) or not _is_alnum_ascii(label[-1]):
        return False
    return all(_is_alnum_ascii(ch) or ch == "-" for ch in label)


def _is_valid_domain(candidate: str) -> bool:
    if len(candidate) > 253:
        return False
    labels = candidate.split(".")
    if len(labels) < 2:
        return False
    if not all(_is_valid_domain_label(label) for label in labels):
        return False
    tld = labels[-1].lower()
    if not (2 <= len(tld) <= 24) or not (tld.isascii() and tld.isalpha()):
        return False
    if tld in _IGNORED_FILE_EXTENSIONS:
        return False
    return True


def _validate_and_normalize_url(candidate: str) -> str | None:
    """Validate URL syntax via stdlib ``urlsplit`` and canonicalize scheme and host."""
    if not candidate or len(candidate) > MAX_URL_LENGTH:
        return None
    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _SUPPORTED_URL_SCHEMES:
        return None
    if not parsed.netloc:
        return None
    host = parsed.hostname
    if not host:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    canonical_host: str
    is_ipv6 = ":" in host
    if is_ipv6:
        try:
            addr6 = ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError:
            return None
        mapped = (
            f"::ffff:{addr6.ipv4_mapped}"
            if addr6.ipv4_mapped is not None
            else str(addr6)
        )
        canonical_host = f"[{mapped}]"
    else:
        try:
            addr4 = ipaddress.IPv4Address(host)
            octets = host.split(".")
            if any(len(o) > 3 or (len(o) > 1 and o.startswith("0")) for o in octets):
                return None
            canonical_host = str(addr4)
        except ipaddress.AddressValueError:
            if not _is_valid_domain(host):
                return None
            canonical_host = host.lower()

    userinfo = ""
    if "@" in parsed.netloc:
        raw_userinfo, _ = parsed.netloc.rsplit("@", 1)
        userinfo = f"{raw_userinfo}@"

    port_suffix = f":{port}" if port is not None else ""
    netloc = f"{userinfo}{canonical_host}{port_suffix}"
    return urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path, parsed.query, parsed.fragment)
    )


def _trim_url_candidate(raw: str) -> str:
    """Trim sentence punctuation and unbalanced closing delimiters from a URL token."""
    trimmed = raw
    while trimmed:
        last = trimmed[-1]
        if last in _URL_TRAILING_PUNCT:
            trimmed = trimmed[:-1]
            continue
        if last == ")" and trimmed.count(")") > trimmed.count("("):
            trimmed = trimmed[:-1]
            continue
        if last == "]" and trimmed.count("]") > trimmed.count("["):
            trimmed = trimmed[:-1]
            continue
        break
    return trimmed


def _extract_urls(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    url_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    """Linear-time bounded extractor for http://, https://, and ftp:// URLs."""
    matches: list[IOCMatch] = []
    n = len(line)
    cursor = 0
    for scheme_match in _URL_SCHEME_RE.finditer(line):
        start = scheme_match.start()
        if start < cursor:
            continue
        if start > 0:
            prev = line[start - 1]
            if _is_alnum_ascii(prev):
                continue
            if prev in ("+", "-", ".") and (
                start >= 2 and _is_alnum_ascii(line[start - 2])
            ):
                continue
        end = scheme_match.end()
        limit = min(n, start + MAX_URL_LENGTH + 1)
        while end < limit:
            ch = line[end]
            code = ord(ch)
            if code < 0x21 or code > 0x7E or ch in _URL_STOP_CHARS:
                break
            end += 1
        if end - start > MAX_URL_LENGTH:
            cursor = end
            continue
        trimmed = _trim_url_candidate(line[start:end])
        actual_end = start + len(trimmed)
        cursor = actual_end
        normalized = _validate_and_normalize_url(trimmed)
        if normalized is None:
            continue
        url_claimed.append((start, actual_end))
        matches.append(
            IOCMatch(
                ioc_type="url",
                value=normalized,
                start_char=start,
                end_char=actual_end,
                byte_offset=record.char_to_stream_byte_offset(start),
                line_number=line_number,
                start_column=start + 1,
                record=record,
                context=_extract_context(line, start, actual_end, context_span),
            )
        )
    return matches


def _is_printable_ascii(text: str) -> bool:
    return all(0x20 <= ord(ch) <= 0x7E for ch in text)


def _read_quoted_value(line: str, quote_pos: int) -> tuple[str, int, int] | None:
    """Read a double- or single-quoted value starting at ``quote_pos`` linearly."""
    quote_char = line[quote_pos]
    n = len(line)
    i = quote_pos + 1
    buf: list[str] = []
    val_start = i
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            nxt = line[i + 1]
            if nxt in (quote_char, "\\"):
                buf.append(nxt)
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue
        if ch == quote_char:
            return "".join(buf), val_start, i
        buf.append(ch)
        i += 1
        if i - val_start > MAX_UA_LENGTH + 64:
            return None
    return None


def _validate_user_agent(
    raw_value: str,
    *,
    require_product: bool = False,
    require_known_or_comment: bool = False,
) -> str | None:
    """Validate and bound a candidate User-Agent string."""
    trimmed = raw_value.strip()
    if not (MIN_UA_LENGTH <= len(trimmed) <= MAX_UA_LENGTH):
        return None
    if not _is_printable_ascii(trimmed):
        return None
    if trimmed.lower() in _UA_PLACEHOLDERS:
        return None
    if "://" in trimmed[:12]:
        return None
    if not ("A" <= trimmed[0] <= "Z" or "a" <= trimmed[0] <= "z"):
        return None
    if require_product or require_known_or_comment:
        if not _UA_PRODUCT_RE.match(trimmed):
            return None
    if require_known_or_comment:
        lowered = trimmed.lower()
        has_known_prefix = lowered.startswith(_UA_KNOWN_PREFIXES)
        has_comment = "(" in trimmed and ")" in trimmed
        if not (has_known_prefix or has_comment):
            return None
    return trimmed


def _extract_user_agents(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    ua_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    """Extract User-Agent strings from explicit keys, HTTP headers, and CLF quotes."""
    matches: list[IOCMatch] = []
    n = len(line)

    # Pass 1: explicit keys/headers (JSON, logfmt, KV, CEF, HTTP User-Agent header).
    for key_match in _UA_KEY_RE.finditer(line):
        k_start, k_end = key_match.span()
        key_lower = key_match.group(0).lower()
        is_short = key_lower in _UA_SHORT_KEYS
        if key_lower not in _UA_EXPLICIT_KEYS and not is_short:
            continue
        # Require clean left boundary (start of line, delimiter, or opening quote for JSON).
        if k_start > 0 and (
            _is_alnum_ascii(line[k_start - 1]) or line[k_start - 1] in ("_", "-")
        ):
            continue

        pos = k_end
        is_json_key = False
        if pos < n and line[pos] == '"' and k_start > 0 and line[k_start - 1] == '"':
            is_json_key = True
            pos += 1
        while pos < n and line[pos] in (" ", "\t"):
            pos += 1
        if pos >= n:
            continue

        sep = line[pos]
        if is_json_key and sep != ":":
            continue
        if sep not in ("=", ":"):
            continue
        if sep == ":" and is_short and not is_json_key:
            # Avoid matching arbitrary prose containing 'ua:'
            continue
        pos += 1
        while pos < n and line[pos] in (" ", "\t"):
            pos += 1
        if pos >= n:
            continue

        val_text: str | None = None
        val_start = pos
        val_end = pos
        if line[pos] in ('"', "'"):
            quoted = _read_quoted_value(line, pos)
            if quoted is None:
                continue
            val_text, val_start, val_end = quoted
        elif sep == ":" and not is_json_key and key_lower == "user-agent":
            # HTTP header style: User-Agent: <value to end-of-line or next control/quote>
            end = pos
            limit = min(n, pos + MAX_UA_LENGTH + 1)
            while end < limit and 0x20 <= ord(line[end]) <= 0x7E:
                end += 1
            val_text = line[pos:end]
            val_start = pos
            val_end = end
        else:
            # Unquoted KV value (logfmt/raw/CEF): read until whitespace.
            end = pos
            limit = min(n, pos + MAX_UA_LENGTH + 1)
            while end < limit and line[end] not in (" ", "\t", ";", ","):
                end += 1
            val_text = line[pos:end]
            val_start = pos
            val_end = end

        validated = _validate_user_agent(val_text, require_product=is_short)
        if validated is None:
            continue
        span = (val_start, val_end)
        if _overlaps(span, ua_claimed):
            continue
        ua_claimed.append(span)
        matches.append(
            IOCMatch(
                ioc_type="user_agent",
                value=validated,
                start_char=val_start,
                end_char=val_end,
                byte_offset=record.char_to_stream_byte_offset(val_start),
                line_number=line_number,
                start_column=val_start + 1,
                record=record,
                context=_extract_context(line, val_start, val_end, context_span),
            )
        )

    # Pass 2: unkeyed quoted CLF/Combined Log Format User-Agent strings.
    idx = 0
    while idx < n:
        q_match = _UA_QUOTED_SCAN_RE.search(line, idx)
        if q_match is None:
            break
        q_pos = q_match.start()
        # Skip values already preceded by '=' or ':' (handled above or belonging to other keys).
        prev = q_pos - 1
        while prev >= 0 and line[prev] in (" ", "\t"):
            prev -= 1
        if prev >= 0 and line[prev] in ("=", ":"):
            idx = q_pos + 1
            continue
        quoted = _read_quoted_value(line, q_pos)
        if quoted is None:
            idx = q_pos + 1
            continue
        val_text, val_start, val_end = quoted
        idx = val_end + 1
        span = (val_start, val_end)
        if _overlaps(span, ua_claimed):
            continue
        validated = _validate_user_agent(val_text, require_known_or_comment=True)
        if validated is None:
            continue
        ua_claimed.append(span)
        matches.append(
            IOCMatch(
                ioc_type="user_agent",
                value=validated,
                start_char=val_start,
                end_char=val_end,
                byte_offset=record.char_to_stream_byte_offset(val_start),
                line_number=line_number,
                start_column=val_start + 1,
                record=record,
                context=_extract_context(line, val_start, val_end, context_span),
            )
        )

    return matches


def _extract_hashes(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    enabled_types: frozenset[str],
    hash_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _HASH_TOKEN_RE.finditer(line):
        token = match.group(0)
        ioc_type = _HASH_LENGTHS.get(len(token))
        if ioc_type is None or ioc_type not in enabled_types:
            continue
        if not all(ch in _HEX_CHARS for ch in token):
            continue
        start, end = match.span()
        byte_offset = record.char_to_stream_byte_offset(start)
        hash_claimed.append((start, end))
        matches.append(
            IOCMatch(
                ioc_type=ioc_type,
                value=token.lower(),
                start_char=start,
                end_char=end,
                byte_offset=byte_offset,
                line_number=line_number,
                start_column=start + 1,
                record=record,
                context=_extract_context(line, start, end, context_span),
            )
        )
    return matches


def _trim_ipv6_token(token: str, start: int, end: int) -> tuple[str, int, int]:
    """Strip single framing colons/dots (e.g. 'src:2001:db8::1.' or '2001:db8::1:')."""
    while token.startswith("."):
        token = token[1:]
        start += 1
    while token.endswith("."):
        token = token[:-1]
        end -= 1
    if token.startswith(":") and not token.startswith("::"):
        token = token[1:]
        start += 1
    if token.endswith(":") and not token.endswith("::"):
        token = token[:-1]
        end -= 1
    return token, start, end


def _strip_known_ipv6_key_prefix(
    line: str,
    raw_token: str,
    raw_start: int,
) -> tuple[str, int] | None:
    """Strip an explicit allowlisted ``key:`` label at a non-alnum boundary.

    Rejects unknown prefixes like ``z200:db8::1`` or ``café2001:db8::1``.
    """
    colon_rel = raw_token.find(":")
    if colon_rel == -1 or raw_token[colon_rel:].startswith("::"):
        return None
    colon_abs = raw_start + colon_rel
    label_start = raw_start
    while label_start > 0 and (
        line[label_start - 1].isalnum() or line[label_start - 1] == "_"
    ):
        label_start -= 1
    if label_start > 0 and line[label_start - 1].isalnum():
        return None
    label = line[label_start:colon_abs].lower()
    if label not in _IPV6_KEY_LABELS:
        return None
    return raw_token[colon_rel + 1 :], colon_abs + 1


def _extract_ipv6(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    blocked: list[tuple[int, int]],
    ipv6_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _IPV6_TOKEN_RE.finditer(line):
        raw_token = match.group(0)
        if raw_token.count(":") < 2:
            continue
        raw_start, raw_end = match.span()
        if raw_start > 0 and line[raw_start - 1].isalnum():
            stripped = _strip_known_ipv6_key_prefix(line, raw_token, raw_start)
            if stripped is None:
                continue
            token, start = stripped
            token, start, end = _trim_ipv6_token(token, start, raw_end)
        else:
            token, start, end = _trim_ipv6_token(raw_token, raw_start, raw_end)
        if not token or token == "::" or token.count(":") < 2:
            continue
        if _overlaps((start, end), blocked) or _overlaps((start, end), ipv6_claimed):
            continue
        if end < len(line) and line[end].isalnum():
            continue
        try:
            addr = ipaddress.IPv6Address(token)
        except ipaddress.AddressValueError:
            continue
        # Canonicalize IPv4-mapped IPv6 explicitly so output is byte-identical
        # across Python 3.11.x/3.12/3.13 patch levels (CPython changed IPv6Address.__str__).
        normalized = (
            f"::ffff:{addr.ipv4_mapped}" if addr.ipv4_mapped is not None else str(addr)
        )
        byte_offset = record.char_to_stream_byte_offset(start)
        ipv6_claimed.append((start, end))
        matches.append(
            IOCMatch(
                ioc_type="ipv6",
                value=normalized,
                start_char=start,
                end_char=end,
                byte_offset=byte_offset,
                line_number=line_number,
                start_column=start + 1,
                record=record,
                context=_extract_context(line, start, end, context_span),
            )
        )
    return matches


def _extract_ipv4(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    blocked: list[tuple[int, int]],
    ipv4_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _IPV4_TOKEN_RE.finditer(line):
        start, end = match.span()
        if _overlaps((start, end), blocked) or _overlaps((start, end), ipv4_claimed):
            continue
        if start > 0 and (_is_alnum_ascii(line[start - 1]) or line[start - 1] == "."):
            continue
        if end < len(line) and (_is_alnum_ascii(line[end]) or line[end] == "."):
            continue
        candidate = match.group(0)
        octets = candidate.split(".")
        if any(len(o) > 3 or (len(o) > 1 and o.startswith("0")) for o in octets):
            continue
        if any(int(o) > 255 for o in octets):
            continue
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            continue
        byte_offset = record.char_to_stream_byte_offset(start)
        ipv4_claimed.append((start, end))
        matches.append(
            IOCMatch(
                ioc_type="ipv4",
                value=str(addr),
                start_char=start,
                end_char=end,
                byte_offset=byte_offset,
                line_number=line_number,
                start_column=start + 1,
                record=record,
                context=_extract_context(line, start, end, context_span),
            )
        )
    return matches


def _extract_domains(
    line: str,
    record: LogRecord,
    line_number: int,
    context_span: int,
    blocked: list[tuple[int, int]],
    domain_claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _DOMAIN_TOKEN_RE.finditer(line):
        start, end = match.span()
        if _overlaps((start, end), blocked) or _overlaps((start, end), domain_claimed):
            continue
        if start > 0 and (
            _is_alnum_ascii(line[start - 1]) or line[start - 1] in (".", "-", "_")
        ):
            continue
        if end < len(line) and (_is_alnum_ascii(line[end]) or line[end] in ("-", "_")):
            continue
        candidate = match.group(0)
        if not _is_valid_domain(candidate):
            continue
        byte_offset = record.char_to_stream_byte_offset(start)
        domain_claimed.append((start, end))
        matches.append(
            IOCMatch(
                ioc_type="domain",
                value=candidate.lower(),
                start_char=start,
                end_char=end,
                byte_offset=byte_offset,
                line_number=line_number,
                start_column=start + 1,
                record=record,
                context=_extract_context(line, start, end, context_span),
            )
        )
    return matches


def extract_iocs_from_record(
    record: LogRecord,
    line_number: int,
    *,
    pack: RulePack | None = None,
    enabled_types: frozenset[str] | None = None,
    context_span: int | None = None,
) -> list[IOCMatch]:
    """Extract all enabled IOCs from a single ``LogRecord``.

    Priority/overlap rules prevent double-reporting embedded spans while keeping
    hashes and URLs extractable inside User-Agent values and hashes inside URLs:

    - ``user_agent`` claims spans against ``ipv6``/``ipv4``/``domain`` (so product
      versions like ``Chrome/120.0.0.0`` are never misread as IPv4).
    - ``url`` claims spans against ``ipv6``/``ipv4``/``domain`` (so a URL's host
      is not double-reported when ``url`` extraction is enabled).
    - ``md5``/``sha1``/``sha256`` claim spans against ``ipv6``/``ipv4``/``domain``.
    - ``ipv6`` claims spans against ``ipv4``/``domain`` (IPv4-mapped IPv6).
    """
    line = record.raw_line
    if not line:
        return []

    if pack is not None:
        active_types = pack.enabled_types
        effective_span = pack.context_span if context_span is None else context_span
    else:
        active_types = enabled_types if enabled_types is not None else _ALL_IOC_TYPES
        effective_span = DEFAULT_CONTEXT_SPAN if context_span is None else context_span

    ua_claimed: list[tuple[int, int]] = []
    url_claimed: list[tuple[int, int]] = []
    hash_claimed: list[tuple[int, int]] = []
    ipv6_claimed: list[tuple[int, int]] = []
    ipv4_claimed: list[tuple[int, int]] = []
    domain_claimed: list[tuple[int, int]] = []

    found: list[IOCMatch] = []
    if "user_agent" in active_types:
        found.extend(
            _extract_user_agents(line, record, line_number, effective_span, ua_claimed)
        )
    if "url" in active_types:
        found.extend(
            _extract_urls(line, record, line_number, effective_span, url_claimed)
        )
    if active_types & {"md5", "sha1", "sha256"}:
        found.extend(
            _extract_hashes(
                line,
                record,
                line_number,
                effective_span,
                active_types,
                hash_claimed,
            )
        )

    net_blocked = ua_claimed + url_claimed + hash_claimed
    if "ipv6" in active_types:
        found.extend(
            _extract_ipv6(
                line, record, line_number, effective_span, net_blocked, ipv6_claimed
            )
        )
    if "ipv4" in active_types:
        found.extend(
            _extract_ipv4(
                line,
                record,
                line_number,
                effective_span,
                net_blocked + ipv6_claimed,
                ipv4_claimed,
            )
        )
    if "domain" in active_types:
        found.extend(
            _extract_domains(
                line,
                record,
                line_number,
                effective_span,
                net_blocked + ipv6_claimed + ipv4_claimed,
                domain_claimed,
            )
        )

    if pack is not None:
        found = [m for m in found if not pack.is_excluded(m.ioc_type, m.value)]

    return sorted(
        found,
        key=lambda m: (m.record.source_path, m.byte_offset, m.ioc_type, m.value),
    )
