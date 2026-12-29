"""Safe path validation, normalization, and deterministic input globbing."""

from __future__ import annotations

import glob
import os
import re
import stat
import sys
import urllib.parse
from pathlib import Path
from typing import Sequence

STDIN_SOURCE = "stdin"
_GLOB_CHARS = frozenset("*?[")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_MACOS_SYSTEM_ALIASES = frozenset({"/var", "/tmp", "/etc"})
_DRIVE_RELATIVE_RE = re.compile(r"\A[A-Za-z]:(?![\\/])")
_DRIVE_ABS_PREFIX_RE = re.compile(r"\A[A-Za-z]:[\\/]")


class UnsafePathError(ValueError):
    """Raised when an input, source, pack, or output path fails safety validation."""


def _reject_null_bytes(raw: str, label: str) -> None:
    """Reject literal or percent-encoded null bytes."""
    if "\x00" in raw or "\x00" in urllib.parse.unquote(raw):
        raise UnsafePathError(f"{label} must not contain null bytes: {raw!r}")


def _reject_windows_quirks(raw: str, label: str) -> None:
    """Reject Windows drive-relative paths (``C:foo``) and NTFS ADS colons."""
    if _DRIVE_RELATIVE_RE.match(raw):
        raise UnsafePathError(f"{label} must not be drive-relative: {raw!r}")
    if os.name == "nt":
        remainder = raw[3:] if _DRIVE_ABS_PREFIX_RE.match(raw) else raw
        if ":" in remainder:
            raise UnsafePathError(
                f"{label} must not contain NTFS alternate data stream colon: {raw!r}"
            )


def _has_parent_traversal(raw: str) -> bool:
    """Return True if path contains a '..' segment using either '/' or '\\'."""
    parts = raw.replace("\\", "/").split("/")
    return any(part == ".." for part in parts)


def _is_unc_path(raw: str) -> bool:
    """Return True if path is a UNC or network share path."""
    return raw.startswith(("\\\\", "//"))


def _has_glob(raw: str) -> bool:
    """Return True if raw string contains glob wildcard characters."""
    return any(ch in raw for ch in _GLOB_CHARS)


def _is_link_or_reparse_point(path: Path) -> bool:
    """Return True if ``path`` is a symlink or Windows NTFS junction/reparse point."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        attrs = getattr(st, "st_file_attributes", 0)
        return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)
    return False


def _assert_no_link_ancestors(
    path: Path,
    *,
    label: str,
    stop_at: Path | None = None,
) -> None:
    """Reject symlinks and NTFS junctions on ``path`` and its ancestor chain.

    When ``stop_at`` is provided and ``path`` is lexically under it, only checks
    components strictly below ``stop_at`` (plus ``path`` itself). Otherwise checks
    every ancestor down to the filesystem root, skipping macOS system aliases
    (``/var``, ``/tmp``, ``/etc``) when running on Darwin.
    """
    abs_path = Path(os.path.abspath(str(path)))
    abs_stop = Path(os.path.abspath(str(stop_at))) if stop_at is not None else None
    current = abs_path
    while True:
        if abs_stop is not None and current == abs_stop:
            break
        if current == current.parent:
            break
        if (
            sys.platform == "darwin"
            and str(current) in _MACOS_SYSTEM_ALIASES
            and current != abs_path
        ):
            current = current.parent
            continue
        if _is_link_or_reparse_point(current):
            raise UnsafePathError(
                f"{label} traverses symlink or NTFS junction: {current!r}"
            )
        current = current.parent


def _glob_anchor(pattern: str) -> Path:
    """Return the static parent directory prefix of an absolute glob pattern."""
    parts = Path(pattern).parts
    anchor_parts: list[str] = []
    for part in parts:
        if _has_glob(part):
            break
        anchor_parts.append(part)
    if not anchor_parts:
        return Path(pattern).anchor and Path(Path(pattern).anchor) or Path.cwd()
    return Path(*anchor_parts)


def validate_output_path(raw: str, *, base_dir: Path | None = None) -> Path:
    """Validate a CLI output file path against traversal, UNC, null-byte, and link attacks."""
    if not raw or not raw.strip():
        raise UnsafePathError("Output path must not be empty")
    _reject_null_bytes(raw, "Output path")
    _reject_windows_quirks(raw, "Output path")
    if _is_unc_path(raw):
        raise UnsafePathError(f"UNC/network output paths are not allowed: {raw!r}")
    if _has_parent_traversal(raw):
        raise UnsafePathError(f"Output path must not contain '..': {raw!r}")
    candidate = Path(raw)
    if not candidate.is_absolute():
        effective_base = (base_dir if base_dir is not None else Path.cwd()).resolve()
        anchored = effective_base / candidate
        resolved = anchored.resolve()
        if not resolved.is_relative_to(effective_base):
            raise UnsafePathError(
                f"Output path escapes base directory via symlink/junction: {raw!r}"
            )
        _assert_no_link_ancestors(anchored, label="Output path", stop_at=effective_base)
    else:
        _assert_no_link_ancestors(candidate, label="Output path")
    return candidate


def validate_pack_path(raw: str, *, base_dir: Path | None = None) -> Path:
    """Validate a CLI rule-pack path against traversal, UNC, null-byte, and link attacks."""
    if not raw or not raw.strip():
        raise UnsafePathError("Pack path must not be empty")
    _reject_null_bytes(raw, "Pack path")
    _reject_windows_quirks(raw, "Pack path")
    if _is_unc_path(raw):
        raise UnsafePathError(f"UNC/network pack paths are not allowed: {raw!r}")
    if _has_parent_traversal(raw):
        raise UnsafePathError(f"Pack path must not contain '..': {raw!r}")

    candidate = Path(raw)
    if not candidate.is_absolute():
        effective_base = (base_dir if base_dir is not None else Path.cwd()).resolve()
        anchored = effective_base / candidate
        resolved = anchored.resolve()
        if not resolved.is_relative_to(effective_base):
            raise UnsafePathError(
                f"Pack path escapes base directory via symlink/junction: {raw!r}"
            )
        _assert_no_link_ancestors(anchored, label="Pack path", stop_at=effective_base)
    else:
        anchored = candidate
        _assert_no_link_ancestors(anchored, label="Pack path")
        resolved = anchored.resolve()

    if not anchored.exists():
        raise FileNotFoundError(f"Pack path does not exist: {raw!r}")
    if not anchored.is_file():
        raise ValueError(f"Pack path is not a regular file: {raw!r}")
    return resolved


def normalize_source_path(raw: str, *, base_dir: Path | None = None) -> str:
    """Normalize a source path to a safe POSIX string for emitted records and findings.

    Relative paths are strictly enforced to stay within ``base_dir`` (after resolving
    symlinks and Windows NTFS junctions); escapes raise ``UnsafePathError``.
    """
    if raw == STDIN_SOURCE:
        return STDIN_SOURCE
    if not raw or not raw.strip():
        raise UnsafePathError("Source path must not be empty")
    _reject_null_bytes(raw, "Source path")
    _reject_windows_quirks(raw, "Source path")
    if _is_unc_path(raw):
        raise UnsafePathError(f"UNC/network source paths are not allowed: {raw!r}")
    if _has_parent_traversal(raw):
        raise UnsafePathError(f"Source path must not contain '..': {raw!r}")

    candidate = Path(raw)
    if base_dir is not None:
        base_resolved = base_dir.resolve()
        anchored = candidate if candidate.is_absolute() else base_resolved / candidate
        resolved = anchored.resolve()
        if resolved.is_relative_to(base_resolved):
            if not candidate.is_absolute():
                _assert_no_link_ancestors(
                    anchored, label="Source path", stop_at=base_resolved
                )
            return resolved.relative_to(base_resolved).as_posix()
        if not candidate.is_absolute():
            raise UnsafePathError(
                f"Source path escapes base directory via symlink/junction: {raw!r}"
            )

    posix = raw.replace("\\", "/")
    while posix.startswith("./"):
        posix = posix[2:]
    return posix


def expand_inputs(
    raw_inputs: Sequence[str],
    *,
    base_dir: Path | None = None,
) -> list[tuple[str, Path | None]]:
    """Expand CLI input specs (stdin '-' or file paths/globs) deterministically.

    Returns a sorted list of ``(source_path, resolved_path_or_none_for_stdin)``.
    Enforces containment within the base directory (or static anchor for absolute globs)
    and rejects symlinks and Windows NTFS junctions on ancestor paths.
    """
    if not raw_inputs:
        raise ValueError("At least one input path, glob, or '-' is required")

    effective_base = (base_dir if base_dir is not None else Path.cwd()).resolve()
    seen_stdin = False
    seen_files: dict[str, tuple[str, Path]] = {}

    for raw in raw_inputs:
        if raw == "-":
            if seen_stdin:
                raise ValueError("Stdin ('-') may only be specified once")
            seen_stdin = True
            continue

        if not raw or not raw.strip():
            raise UnsafePathError("Input path must not be empty")
        _reject_null_bytes(raw, "Input path")
        _reject_windows_quirks(raw, "Input path")
        if _is_unc_path(raw):
            raise UnsafePathError(f"UNC/network input paths are not allowed: {raw!r}")
        if _has_parent_traversal(raw):
            raise UnsafePathError(f"Input path must not contain '..': {raw!r}")

        if _has_glob(raw):
            anchor = (
                _glob_anchor(raw).resolve()
                if Path(raw).is_absolute()
                else effective_base
            )
            glob_pattern = raw if Path(raw).is_absolute() else str(effective_base / raw)
            matches = sorted(glob.glob(glob_pattern, recursive=True))
            file_matches = [Path(m) for m in matches if not Path(m).is_dir()]
            if not file_matches:
                raise FileNotFoundError(f"Input glob matched no files: {raw!r}")
            for path in file_matches:
                if not path.is_file():
                    raise FileNotFoundError(f"Input path is not a regular file: {path}")
                if Path(raw).is_absolute():
                    _assert_no_link_ancestors(path, label="Input path")
                else:
                    _assert_no_link_ancestors(
                        path, label="Input path", stop_at=effective_base
                    )
                resolved = path.resolve()
                if not resolved.is_relative_to(anchor):
                    raise UnsafePathError(
                        f"Input glob match escapes base directory via symlink/junction: {path}"
                    )
                source_path = normalize_source_path(str(path), base_dir=effective_base)
                seen_files[str(resolved)] = (source_path, resolved)
        else:
            path = Path(raw)
            if not path.is_absolute():
                anchored = effective_base / path
                _assert_no_link_ancestors(
                    anchored, label="Input path", stop_at=effective_base
                )
            else:
                anchored = path
                _assert_no_link_ancestors(anchored, label="Input path")
            if not anchored.exists():
                raise FileNotFoundError(f"Input path does not exist: {raw!r}")
            if not anchored.is_file():
                raise ValueError(f"Input path is not a regular file: {raw!r}")
            resolved = anchored.resolve()
            if not path.is_absolute() and not resolved.is_relative_to(effective_base):
                raise UnsafePathError(
                    f"Input path escapes base directory via symlink/junction: {raw!r}"
                )
            source_path = normalize_source_path(raw, base_dir=effective_base)
            seen_files[str(resolved)] = (source_path, resolved)

    result: list[tuple[str, Path | None]] = []
    if seen_stdin:
        result.append((STDIN_SOURCE, None))
    result.extend(sorted(seen_files.values(), key=lambda item: (item[0], str(item[1]))))
    return result
