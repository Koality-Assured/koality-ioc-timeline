"""Deterministic core IOC extractor (IPv4, IPv6, domain, MD5, SHA-1, SHA-256).

Zero network calls, zero LLM calls, and strictly linear token scanners to avoid
catastrophic regex backtracking (ReDoS).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from ioc_timeline.records import LogRecord

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256"}

_HASH_TOKEN_RE = re.compile(r"[0-9A-Za-z]+")
_IPV6_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]+")
_IPV4_TOKEN_RE = re.compile(r"\d+(?:\.\d+){3}")
_DOMAIN_TOKEN_RE = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")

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


def _overlaps(span: tuple[int, int], claimed: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < c_end and end > c_start for c_start, c_end in claimed)


def _is_alnum_ascii(ch: str) -> bool:
    return ("0" <= ch <= "9") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")


def _extract_hashes(
    line: str,
    record: LogRecord,
    line_number: int,
    claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _HASH_TOKEN_RE.finditer(line):
        token = match.group(0)
        ioc_type = _HASH_LENGTHS.get(len(token))
        if ioc_type is None:
            continue
        if not all(ch in _HEX_CHARS for ch in token):
            continue
        start, end = match.span()
        byte_offset = record.char_to_stream_byte_offset(start)
        claimed.append((start, end))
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
    claimed: list[tuple[int, int]],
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
        if _overlaps((start, end), claimed):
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
        claimed.append((start, end))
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
            )
        )
    return matches


def _extract_ipv4(
    line: str,
    record: LogRecord,
    line_number: int,
    claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _IPV4_TOKEN_RE.finditer(line):
        start, end = match.span()
        if _overlaps((start, end), claimed):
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
        claimed.append((start, end))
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
            )
        )
    return matches


def _is_valid_domain_label(label: str) -> bool:
    if not (1 <= len(label) <= 63):
        return False
    if not _is_alnum_ascii(label[0]) or not _is_alnum_ascii(label[-1]):
        return False
    return all(_is_alnum_ascii(ch) or ch == "-" for ch in label)


def _extract_domains(
    line: str,
    record: LogRecord,
    line_number: int,
    claimed: list[tuple[int, int]],
) -> list[IOCMatch]:
    matches: list[IOCMatch] = []
    for match in _DOMAIN_TOKEN_RE.finditer(line):
        start, end = match.span()
        if _overlaps((start, end), claimed):
            continue
        if start > 0 and (
            _is_alnum_ascii(line[start - 1]) or line[start - 1] in (".", "-", "_")
        ):
            continue
        if end < len(line) and (_is_alnum_ascii(line[end]) or line[end] in ("-", "_")):
            continue
        candidate = match.group(0)
        if len(candidate) > 253:
            continue
        labels = candidate.split(".")
        if len(labels) < 2:
            continue
        if not all(_is_valid_domain_label(label) for label in labels):
            continue
        tld = labels[-1].lower()
        if not (2 <= len(tld) <= 24) or not (tld.isascii() and tld.isalpha()):
            continue
        if tld in _IGNORED_FILE_EXTENSIONS:
            continue
        byte_offset = record.char_to_stream_byte_offset(start)
        claimed.append((start, end))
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
            )
        )
    return matches


def extract_iocs_from_record(record: LogRecord, line_number: int) -> list[IOCMatch]:
    """Extract all supported Slice 0 IOCs from a single ``LogRecord``.

    Extraction runs in priority order (SHA-256/SHA-1/MD5 -> IPv6 -> IPv4 -> domain)
    so embedded spans such as IPv4-mapped IPv6 addresses are never double-reported.
    """
    line = record.raw_line
    if not line:
        return []
    claimed: list[tuple[int, int]] = []
    found: list[IOCMatch] = []
    found.extend(_extract_hashes(line, record, line_number, claimed))
    found.extend(_extract_ipv6(line, record, line_number, claimed))
    found.extend(_extract_ipv4(line, record, line_number, claimed))
    found.extend(_extract_domains(line, record, line_number, claimed))
    return sorted(
        found,
        key=lambda m: (m.record.source_path, m.byte_offset, m.ioc_type, m.value),
    )
