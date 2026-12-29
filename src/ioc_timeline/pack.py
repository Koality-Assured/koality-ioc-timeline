"""Versioned TOML rule pack loader, strict validator, and SemVer compat checker."""

from __future__ import annotations

import errno
import hashlib
import importlib.resources
import ipaddress
import os
import re
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ioc_timeline import PACK_SCHEMA_VERSION, __version__
from ioc_timeline.paths import UnsafePathError, validate_pack_path
from ioc_timeline.validators import validate_and_normalize_url

SUPPORTED_IOC_TYPES: tuple[str, ...] = (
    "ipv4",
    "ipv6",
    "domain",
    "md5",
    "sha1",
    "sha256",
    "url",
    "user_agent",
)

DEFAULT_CONTEXT_SPAN = 32
MAX_CONTEXT_SPAN = 256
MAX_PACK_BYTES = 1_048_576  # 1 MiB
MAX_TOML_DEPTH = 16
MAX_SEMVER_DIGITS = 18
MAX_EXCLUSION_ENTRIES = 10_000
MAX_DESCRIPTION_CHARS = 512

DEFAULT_PACK_PARTS = ("rules", "pack-v1", "pack.toml")

_TOP_LEVEL_REQUIRED = frozenset(
    {"schema_version", "id", "version", "engine_compat", "enabled_types"}
)
_TOP_LEVEL_ALLOWED = _TOP_LEVEL_REQUIRED | {"description", "context", "exclusions"}
_CONTEXT_ALLOWED = frozenset({"span_chars"})
_EXCLUSIONS_ALLOWED = frozenset(
    {
        "values",
        "domains",
        "ips",
        "hashes",
        "urls",
        "url_prefixes",
        "user_agents",
        "user_agent_prefixes",
    }
)

_PACK_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\Z")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_SEMVER_RE = re.compile(
    r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z"
)
_COMPAT_CLAUSE_RE = re.compile(r"\A(>=|<=|!=|==|>|<)?\s*([^\s,]+)\Z")
_HEX_HASH_RE = re.compile(r"\A(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\Z")
_DOMAIN_LABEL_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_SUPPORTED_OPERATORS = frozenset({"==", "!=", ">=", "<=", ">", "<"})


class RulePackError(ValueError):
    """Raised when a rule pack fails path, TOML, schema, or compatibility checks."""


@dataclass(frozen=True)
class SemVer:
    """Strict SemVer 2.0.0 version supporting precedence comparison."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: str = ""

    def _compare_prerelease(self, other: SemVer) -> int:
        if not self.prerelease and not other.prerelease:
            return 0
        if not self.prerelease:
            return 1
        if not other.prerelease:
            return -1
        for left, right in zip(self.prerelease, other.prerelease):
            if left == right:
                continue
            left_num = left.isascii() and left.isdigit()
            right_num = right.isascii() and right.isdigit()
            if left_num and right_num:
                return -1 if int(left) < int(right) else 1
            if left_num != right_num:
                return -1 if left_num else 1
            return -1 if left < right else 1
        if len(self.prerelease) == len(other.prerelease):
            return 0
        return -1 if len(self.prerelease) < len(other.prerelease) else 1

    def compare(self, other: SemVer) -> int:
        lhs = (self.major, self.minor, self.patch)
        rhs = (other.major, other.minor, other.patch)
        if lhs < rhs:
            return -1
        if lhs > rhs:
            return 1
        return self._compare_prerelease(other)


def parse_semver(value: str, *, label: str = "version") -> SemVer:
    """Parse a strict ASCII SemVer 2.0.0 string without leading zeros."""
    if not isinstance(value, str) or not value:
        raise RulePackError(f"Invalid {label}: expected non-empty SemVer string")
    match = _SEMVER_RE.match(value)
    if not match:
        raise RulePackError(f"Invalid {label} SemVer string: {value!r}")
    for group_idx in (1, 2, 3):
        digits = match.group(group_idx)
        if len(digits) > MAX_SEMVER_DIGITS:
            raise RulePackError(
                f"Invalid {label}: numeric component exceeds {MAX_SEMVER_DIGITS} digits: {value!r}"
            )
    major, minor, patch = (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
    )
    pre_raw = match.group(4)
    prerelease: tuple[str, ...] = ()
    if pre_raw is not None:
        parts = pre_raw.split(".")
        for part in parts:
            if part.isascii() and part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    raise RulePackError(
                        f"Invalid {label} prerelease identifier with leading zero: {value!r}"
                    )
                if len(part) > MAX_SEMVER_DIGITS:
                    raise RulePackError(
                        f"Invalid {label}: numeric prerelease identifier exceeds "
                        f"{MAX_SEMVER_DIGITS} digits: {value!r}"
                    )
        prerelease = tuple(parts)
    build = match.group(5) or ""
    return SemVer(
        major=major,
        minor=minor,
        patch=patch,
        prerelease=prerelease,
        build=build,
    )


def parse_engine_compat(spec: str) -> list[tuple[str, SemVer]]:
    """Parse a comma-separated SemVer compatibility range (e.g. ``>=0.1.0,<0.2.0``)."""
    if not isinstance(spec, str):
        raise RulePackError("engine_compat must be a string")
    if _CONTROL_CHAR_RE.search(spec) or spec != spec.strip() or not spec:
        raise RulePackError(f"Invalid engine_compat range: {spec!r}")

    clauses: list[tuple[str, SemVer]] = []
    for raw_clause in spec.split(","):
        clause = raw_clause.strip()
        if not clause:
            raise RulePackError(f"Empty clause in engine_compat range: {spec!r}")
        match = _COMPAT_CLAUSE_RE.match(clause)
        if not match:
            raise RulePackError(
                f"Invalid comparator clause {clause!r} in engine_compat {spec!r}"
            )
        op = match.group(1) or "=="
        if op not in _SUPPORTED_OPERATORS:
            raise RulePackError(
                f"Unsupported operator {op!r} in engine_compat {spec!r}"
            )
        version = parse_semver(match.group(2), label="engine_compat")
        clauses.append((op, version))
    return clauses


def is_engine_compatible(engine_version: str, spec: str) -> bool:
    """Return True if ``engine_version`` satisfies all clauses in ``spec``."""
    actual = parse_semver(engine_version, label="engine version")
    for op, target in parse_engine_compat(spec):
        cmp = actual.compare(target)
        if op == "==" and cmp != 0:
            return False
        if op == "!=" and cmp == 0:
            return False
        if op == ">=" and cmp < 0:
            return False
        if op == "<=" and cmp > 0:
            return False
        if op == ">" and cmp <= 0:
            return False
        if op == "<" and cmp >= 0:
            return False
    return True


@dataclass(frozen=True)
class RulePackExclusions:
    """Normalized allowlist/exclusion rules defined by a rule pack."""

    values: frozenset[str] = field(default_factory=frozenset)
    domains: frozenset[str] = field(default_factory=frozenset)
    domain_wildcards: tuple[str, ...] = ()
    ip_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    hashes: frozenset[str] = field(default_factory=frozenset)
    urls: frozenset[str] = field(default_factory=frozenset)
    url_prefixes: tuple[str, ...] = ()
    user_agents_lower: frozenset[str] = field(default_factory=frozenset)
    user_agent_prefixes_lower: tuple[str, ...] = ()

    def is_excluded(self, ioc_type: str, value: str) -> bool:
        """Return True if an extracted IOC should be excluded by this pack."""
        if value in self.values or value.lower() in self.values:
            return True
        if ioc_type == "domain":
            lowered = value.lower()
            if lowered in self.domains:
                return True
            for suffix in self.domain_wildcards:
                if lowered == suffix or lowered.endswith(f".{suffix}"):
                    return True
        elif ioc_type in ("ipv4", "ipv6"):
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                return False
            for net in self.ip_networks:
                if addr.version == net.version and addr in net:
                    return True
        elif ioc_type in ("md5", "sha1", "sha256"):
            if value.lower() in self.hashes:
                return True
        elif ioc_type == "url":
            if value in self.urls:
                return True
            for prefix in self.url_prefixes:
                if value.startswith(prefix):
                    return True
        elif ioc_type == "user_agent":
            lowered = value.lower()
            if lowered in self.user_agents_lower:
                return True
            for prefix in self.user_agent_prefixes_lower:
                if lowered.startswith(prefix):
                    return True
        return False


@dataclass(frozen=True)
class RulePack:
    """Validated immutable rule pack loaded from TOML."""

    schema_version: str
    id: str
    version: str
    description: str
    engine_compat: str
    enabled_types: frozenset[str]
    context_span: int
    exclusions: RulePackExclusions
    sha256: str
    source_path: str

    def is_enabled(self, ioc_type: str) -> bool:
        return ioc_type in self.enabled_types

    def is_excluded(self, ioc_type: str, value: str) -> bool:
        return self.exclusions.is_excluded(ioc_type, value)

    def summary_dict(self, *, engine_version: str = __version__) -> dict[str, Any]:
        """Return deterministic metadata summary for CLI inspection."""
        return {
            "compatible": is_engine_compatible(engine_version, self.engine_compat),
            "context_span": self.context_span,
            "description": self.description,
            "enabled_types": sorted(self.enabled_types),
            "engine_compat": self.engine_compat,
            "engine_version": engine_version,
            "id": self.id,
            "schema_version": self.schema_version,
            "sha256": self.sha256,
            "version": self.version,
        }


def _count_key_segments(key_text: str) -> int:
    """Count dot-separated TOML key segments, respecting quoted key segments."""
    segments = 0
    in_basic = False
    in_literal = False
    escaped = False
    has_token = False
    for ch in key_text:
        if in_basic:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_basic = False
        elif in_literal:
            if ch == "'":
                in_literal = False
        elif ch == '"':
            in_basic = True
            has_token = True
        elif ch == "'":
            in_literal = True
            has_token = True
        elif ch == ".":
            if has_token:
                segments += 1
                has_token = False
        elif ch not in (" ", "\t"):
            has_token = True
    if has_token:
        segments += 1
    return segments


def _check_toml_line_key_depth(line: str, max_depth: int) -> None:
    """Enforce dotted-key segment depth on TOML table headers and key assignments."""
    stripped = line.lstrip(" \t")
    if not stripped or stripped.startswith("#"):
        return
    if stripped.startswith("["):
        is_array_table = stripped.startswith("[[")
        open_len = 2 if is_array_table else 1
        close_tok = "]]" if is_array_table else "]"
        end_idx = stripped.find(close_tok, open_len)
        if end_idx > open_len:
            header = stripped[open_len:end_idx]
            if _count_key_segments(header) > max_depth:
                raise RulePackError(
                    f"Rule pack TOML exceeds maximum key nesting depth ({max_depth})"
                )
        return
    # Scan for top-level '=' outside quotes to extract the LHS key path.
    in_basic = False
    in_literal = False
    escaped = False
    for idx, ch in enumerate(stripped):
        if in_basic:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_basic = False
        elif in_literal:
            if ch == "'":
                in_literal = False
        elif ch == '"':
            in_basic = True
        elif ch == "'":
            in_literal = True
        elif ch == "#":
            return
        elif ch == "=":
            if _count_key_segments(stripped[:idx]) > max_depth:
                raise RulePackError(
                    f"Rule pack TOML exceeds maximum key nesting depth ({max_depth})"
                )
            return


def _check_parsed_dict_depth(data: Any, max_depth: int = MAX_TOML_DEPTH) -> None:
    """Iteratively verify parsed TOML container depth stays within ``max_depth``."""
    stack: list[tuple[Any, int]] = [(data, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > max_depth:
            raise RulePackError(
                f"Rule pack TOML exceeds maximum nesting depth ({max_depth})"
            )
        if isinstance(item, dict):
            for val in item.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(item, list):
            for val in item:
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))


def _check_toml_nesting_depth(text: str, max_depth: int = MAX_TOML_DEPTH) -> None:
    """Linear-time TOML nesting & dotted-key depth guard before ``tomllib.loads``.

    Handles TOML 1.0 multiline closing delimiters of 3, 4, or 5 consecutive quotes
    so ``\"\"\"\"`` / ``''''`` cannot desynchronize string tracking.
    """
    depth = 0
    in_basic = False
    in_basic_multi = False
    in_literal = False
    in_literal_multi = False
    escaped = False
    at_line_start = True
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_basic_multi:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif text[i : i + 3] == '"""':
                qend = i + 3
                while qend < n and text[qend] == '"':
                    qend += 1
                qcount = qend - i
                if qcount >= 6:
                    raise RulePackError(
                        "Invalid multiline basic string delimiter in rule pack TOML"
                    )
                in_basic_multi = False
                i = qend - 1
            elif ch == "\n":
                at_line_start = False
        elif in_basic:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_basic = False
        elif in_literal_multi:
            if text[i : i + 3] == "'''":
                qend = i + 3
                while qend < n and text[qend] == "'":
                    qend += 1
                qcount = qend - i
                if qcount >= 6:
                    raise RulePackError(
                        "Invalid multiline literal string delimiter in rule pack TOML"
                    )
                in_literal_multi = False
                i = qend - 1
            elif ch == "\n":
                at_line_start = False
        elif in_literal:
            if ch == "'":
                in_literal = False
        else:
            if at_line_start and depth == 0:
                line_end = text.find("\n", i)
                line_slice = text[i:] if line_end == -1 else text[i:line_end]
                _check_toml_line_key_depth(line_slice, max_depth)
                at_line_start = False
            if ch == "\n":
                at_line_start = True
            elif ch == "#":
                newline = text.find("\n", i)
                if newline == -1:
                    break
                i = newline
                at_line_start = True
            elif text[i : i + 3] == '"""':
                in_basic_multi = True
                i += 2
            elif ch == '"':
                in_basic = True
            elif text[i : i + 3] == "'''":
                in_literal_multi = True
                i += 2
            elif ch == "'":
                in_literal = True
            elif ch in ("[", "{"):
                depth += 1
                if depth > max_depth:
                    raise RulePackError(
                        f"Rule pack TOML exceeds maximum nesting depth ({max_depth})"
                    )
            elif ch in ("]", "}"):
                depth -= 1
                if depth < 0:
                    raise RulePackError(
                        "Unbalanced closing delimiter in rule pack TOML"
                    )
        i += 1


def _validate_str_list(
    raw: Any,
    *,
    field_name: str,
) -> list[str]:
    if not isinstance(raw, list):
        raise RulePackError(f"exclusions.{field_name} must be a list of strings")
    result: list[str] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, str) or not item:
            raise RulePackError(
                f"exclusions.{field_name}[{idx}] must be a non-empty string"
            )
        if _CONTROL_CHAR_RE.search(item):
            raise RulePackError(
                f"exclusions.{field_name}[{idx}] must not contain control characters"
            )
        result.append(item)
    return result


def _validate_domain_pattern(entry: str) -> tuple[bool, str]:
    lowered = entry.lower()
    is_wildcard = lowered.startswith("*.")
    target = lowered[2:] if is_wildcard else lowered
    if not target or len(target) > 253:
        raise RulePackError(f"Invalid exclusion domain: {entry!r}")
    labels = target.split(".")
    if len(labels) < 2 or not all(_DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
        raise RulePackError(f"Invalid exclusion domain: {entry!r}")
    return is_wildcard, target


def _validate_exclusions(raw: Any) -> RulePackExclusions:
    if not isinstance(raw, dict):
        raise RulePackError("[exclusions] must be a table")
    unknown = sorted(set(raw.keys()) - _EXCLUSIONS_ALLOWED)
    if unknown:
        raise RulePackError(f"Unknown key(s) in [exclusions]: {', '.join(unknown)}")

    total_entries = 0
    for key in _EXCLUSIONS_ALLOWED:
        if key in raw:
            val = raw[key]
            if not isinstance(val, list):
                raise RulePackError(f"exclusions.{key} must be a list of strings")
            total_entries += len(val)
    if total_entries > MAX_EXCLUSION_ENTRIES:
        raise RulePackError(
            f"[exclusions] exceeds max entry limit ({MAX_EXCLUSION_ENTRIES})"
        )

    values_raw = _validate_str_list(raw.get("values", []), field_name="values")
    values = frozenset(item for item in values_raw) | frozenset(
        item.lower() for item in values_raw
    )

    exact_domains: set[str] = set()
    wildcards: set[str] = set()
    for entry in _validate_str_list(raw.get("domains", []), field_name="domains"):
        is_wild, normalized = _validate_domain_pattern(entry)
        if is_wild:
            wildcards.add(normalized)
        else:
            exact_domains.add(normalized)

    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for entry in _validate_str_list(raw.get("ips", []), field_name="ips"):
        try:
            networks.append(ipaddress.ip_network(entry, strict=False))
        except ValueError as exc:
            raise RulePackError(f"Invalid exclusion IP/CIDR {entry!r}: {exc}") from exc

    hashes: set[str] = set()
    for entry in _validate_str_list(raw.get("hashes", []), field_name="hashes"):
        if not _HEX_HASH_RE.match(entry):
            raise RulePackError(
                f"Invalid exclusion hash (expected 32/40/64 hex chars): {entry!r}"
            )
        hashes.add(entry.lower())

    urls: set[str] = set()
    for entry in _validate_str_list(raw.get("urls", []), field_name="urls"):
        normalized_url = validate_and_normalize_url(entry)
        if normalized_url is None:
            raise RulePackError(f"Invalid exclusion URL: {entry!r}")
        urls.add(normalized_url)

    url_prefixes: list[str] = []
    for entry in _validate_str_list(
        raw.get("url_prefixes", []), field_name="url_prefixes"
    ):
        normalized_prefix = validate_and_normalize_url(entry)
        if normalized_prefix is None:
            raise RulePackError(f"Invalid exclusion URL prefix: {entry!r}")
        url_prefixes.append(normalized_prefix)

    user_agents = frozenset(
        item.lower()
        for item in _validate_str_list(
            raw.get("user_agents", []), field_name="user_agents"
        )
    )
    user_agent_prefixes = tuple(
        sorted(
            {
                item.lower()
                for item in _validate_str_list(
                    raw.get("user_agent_prefixes", []),
                    field_name="user_agent_prefixes",
                )
            }
        )
    )

    return RulePackExclusions(
        values=values,
        domains=frozenset(exact_domains),
        domain_wildcards=tuple(sorted(wildcards)),
        ip_networks=tuple(networks),
        hashes=frozenset(hashes),
        urls=frozenset(urls),
        url_prefixes=tuple(sorted(set(url_prefixes))),
        user_agents_lower=user_agents,
        user_agent_prefixes_lower=user_agent_prefixes,
    )


def validate_rule_pack_data(
    data: Any,
    *,
    sha256: str,
    source_path: str,
    engine_version: str = __version__,
    check_compat: bool = True,
) -> RulePack:
    """Validate parsed TOML data against the rule pack v1 schema."""
    if not isinstance(data, dict):
        raise RulePackError("Rule pack root must be a TOML table")

    unknown_top = sorted(set(data.keys()) - _TOP_LEVEL_ALLOWED)
    if unknown_top:
        raise RulePackError(f"Unknown top-level key(s): {', '.join(unknown_top)}")
    missing_top = sorted(_TOP_LEVEL_REQUIRED - set(data.keys()))
    if missing_top:
        raise RulePackError(
            f"Missing required top-level key(s): {', '.join(missing_top)}"
        )

    schema_version = data["schema_version"]
    if schema_version != PACK_SCHEMA_VERSION or not isinstance(schema_version, str):
        raise RulePackError(
            f"Unsupported rule pack schema_version: {schema_version!r} "
            f"(expected {PACK_SCHEMA_VERSION!r})"
        )

    pack_id = data["id"]
    if not isinstance(pack_id, str) or not _PACK_ID_RE.match(pack_id):
        raise RulePackError(
            f"Invalid rule pack id {pack_id!r}: must match ^[a-z0-9][a-z0-9._-]{{0,63}}$"
        )

    pack_version = data["version"]
    parse_semver(pack_version, label="pack version")

    description = data.get("description", "")
    if not isinstance(description, str):
        raise RulePackError("description must be a string")
    if len(description) > MAX_DESCRIPTION_CHARS or _CONTROL_CHAR_RE.search(description):
        raise RulePackError(
            f"description must be <= {MAX_DESCRIPTION_CHARS} chars with no control chars"
        )

    engine_compat = data["engine_compat"]
    parse_engine_compat(engine_compat)
    if check_compat and not is_engine_compatible(engine_version, engine_compat):
        raise RulePackError(
            f"Rule pack {pack_id!r} v{pack_version} requires engine {engine_compat!r}, "
            f"but current engine version is {engine_version!r}"
        )

    raw_enabled = data["enabled_types"]
    if not isinstance(raw_enabled, dict):
        raise RulePackError("[enabled_types] must be a table")
    expected_types = set(SUPPORTED_IOC_TYPES)
    unknown_types = sorted(set(raw_enabled.keys()) - expected_types)
    if unknown_types:
        raise RulePackError(
            f"Unknown IOC type(s) in [enabled_types]: {', '.join(unknown_types)}"
        )
    missing_types = sorted(expected_types - set(raw_enabled.keys()))
    if missing_types:
        raise RulePackError(
            f"Missing IOC type(s) in [enabled_types]: {', '.join(missing_types)}"
        )
    enabled_types: set[str] = set()
    for ioc_type, flag in raw_enabled.items():
        if not isinstance(flag, bool):
            raise RulePackError(
                f"enabled_types.{ioc_type} must be a boolean, got {type(flag).__name__}"
            )
        if flag:
            enabled_types.add(ioc_type)

    raw_context = data.get("context", {})
    if not isinstance(raw_context, dict):
        raise RulePackError("[context] must be a table")
    unknown_ctx = sorted(set(raw_context.keys()) - _CONTEXT_ALLOWED)
    if unknown_ctx:
        raise RulePackError(f"Unknown key(s) in [context]: {', '.join(unknown_ctx)}")
    span_chars = raw_context.get("span_chars", DEFAULT_CONTEXT_SPAN)
    if (
        isinstance(span_chars, bool)
        or not isinstance(span_chars, int)
        or not (0 <= span_chars <= MAX_CONTEXT_SPAN)
    ):
        raise RulePackError(
            f"context.span_chars must be an integer between 0 and {MAX_CONTEXT_SPAN}"
        )

    exclusions = _validate_exclusions(data.get("exclusions", {}))

    return RulePack(
        schema_version=schema_version,
        id=pack_id,
        version=pack_version,
        description=description,
        engine_compat=engine_compat,
        enabled_types=frozenset(enabled_types),
        context_span=span_chars,
        exclusions=exclusions,
        sha256=sha256,
        source_path=source_path,
    )


def _parse_pack_bytes(
    raw_bytes: bytes,
    *,
    source_path: str,
    engine_version: str = __version__,
    check_compat: bool = True,
) -> RulePack:
    if len(raw_bytes) > MAX_PACK_BYTES:
        raise RulePackError(
            f"Rule pack exceeds maximum file size ({MAX_PACK_BYTES} bytes): {source_path!r}"
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RulePackError(f"Rule pack is not valid UTF-8: {exc}") from exc

    _check_toml_nesting_depth(text, max_depth=MAX_TOML_DEPTH)
    try:
        parsed = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise RulePackError(f"Failed to parse rule pack TOML: {exc}") from exc

    _check_parsed_dict_depth(parsed, max_depth=MAX_TOML_DEPTH)
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    return validate_rule_pack_data(
        parsed,
        sha256=sha256,
        source_path=source_path,
        engine_version=engine_version,
        check_compat=check_compat,
    )


def _read_pack_bytes_safe(path: Path, *, max_bytes: int = MAX_PACK_BYTES) -> bytes:
    """Open a validated rule pack without following symlinks and perform a bounded read."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafePathError(f"Pack path must not be a symlink: {path!r}") from exc
        raise RulePackError(f"Failed to open rule pack {path!r}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RulePackError(f"Rule pack is not a regular file: {path!r}")
        if st.st_size > max_bytes:
            raise RulePackError(
                f"Rule pack exceeds maximum file size ({max_bytes} bytes): {path!r}"
            )
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise RulePackError(
                f"Rule pack exceeds maximum file size ({max_bytes} bytes): {path!r}"
            )
        return b"".join(chunks)
    finally:
        os.close(fd)


def load_rule_pack(
    path: str | Path,
    *,
    base_dir: Path | None = None,
    engine_version: str = __version__,
    check_compat: bool = True,
) -> RulePack:
    """Safely validate path, read raw bytes without following links, hash SHA-256, and parse."""
    validated_path = validate_pack_path(str(path), base_dir=base_dir)
    raw_bytes = _read_pack_bytes_safe(validated_path)
    return _parse_pack_bytes(
        raw_bytes,
        source_path=str(validated_path),
        engine_version=engine_version,
        check_compat=check_compat,
    )


def default_rule_pack_path() -> Path:
    """Locate the shipped default rule pack file (wheel resource or repository root)."""
    try:
        pkg_pack = importlib.resources.files("ioc_timeline").joinpath(
            *DEFAULT_PACK_PARTS
        )
        if pkg_pack.is_file():
            return Path(str(pkg_pack))
    except (ModuleNotFoundError, FileNotFoundError, TypeError):
        pass

    repo_pack = Path(__file__).resolve().parents[2].joinpath(*DEFAULT_PACK_PARTS)
    if repo_pack.is_file():
        return repo_pack

    raise RulePackError(
        f"Could not locate default rule pack {'/'.join(DEFAULT_PACK_PARTS)}"
    )


def load_default_rule_pack(
    *,
    engine_version: str = __version__,
    check_compat: bool = True,
) -> RulePack:
    """Load and validate the bundled default v1 rule pack."""
    pack_path = default_rule_pack_path()
    try:
        raw_bytes = pack_path.read_bytes()
    except OSError as exc:
        raise RulePackError(
            f"Failed to read default rule pack {pack_path!r}: {exc}"
        ) from exc
    return _parse_pack_bytes(
        raw_bytes,
        source_path="/".join(DEFAULT_PACK_PARTS),
        engine_version=engine_version,
        check_compat=check_compat,
    )
