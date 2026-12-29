"""Safe path validation, normalization, and deterministic input globbing."""

from __future__ import annotations

import glob
import urllib.parse
from pathlib import Path
from typing import Sequence

STDIN_SOURCE = "stdin"
_GLOB_CHARS = frozenset("*?[")


class UnsafePathError(ValueError):
    """Raised when an input, source, or output path fails safety validation."""


def _reject_null_bytes(raw: str, label: str) -> None:
    """Reject literal or percent-encoded null bytes."""
    if "\x00" in raw or "\x00" in urllib.parse.unquote(raw):
        raise UnsafePathError(f"{label} must not contain null bytes: {raw!r}")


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
    """Validate a CLI output file path against traversal, UNC, null-byte, and escape attacks."""
    if not raw or not raw.strip():
        raise UnsafePathError("Output path must not be empty")
    _reject_null_bytes(raw, "Output path")
    if _is_unc_path(raw):
        raise UnsafePathError(f"UNC/network output paths are not allowed: {raw!r}")
    if _has_parent_traversal(raw):
        raise UnsafePathError(f"Output path must not contain '..': {raw!r}")
    candidate = Path(raw)
    if not candidate.is_absolute():
        effective_base = (base_dir if base_dir is not None else Path.cwd()).resolve()
        resolved = candidate.resolve()
        if not resolved.is_relative_to(effective_base):
            raise UnsafePathError(
                f"Output path escapes base directory via symlink/junction: {raw!r}"
            )
    return candidate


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
    if _is_unc_path(raw):
        raise UnsafePathError(f"UNC/network source paths are not allowed: {raw!r}")
    if _has_parent_traversal(raw):
        raise UnsafePathError(f"Source path must not contain '..': {raw!r}")

    candidate = Path(raw)
    if base_dir is not None:
        base_resolved = base_dir.resolve()
        resolved = candidate.resolve()
        if resolved.is_relative_to(base_resolved):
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
    so symlinks and Windows NTFS junctions cannot escape.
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
            matches = sorted(glob.glob(raw, recursive=True))
            file_matches = [Path(m) for m in matches if not Path(m).is_dir()]
            if not file_matches:
                raise FileNotFoundError(f"Input glob matched no files: {raw!r}")
            for path in file_matches:
                if not path.is_file():
                    raise FileNotFoundError(f"Input path is not a regular file: {path}")
                resolved = path.resolve()
                if not resolved.is_relative_to(anchor):
                    raise UnsafePathError(
                        f"Input glob match escapes base directory via symlink/junction: {path}"
                    )
                source_path = normalize_source_path(str(path), base_dir=effective_base)
                seen_files[str(resolved)] = (source_path, resolved)
        else:
            path = Path(raw)
            if not path.exists():
                raise FileNotFoundError(f"Input path does not exist: {raw!r}")
            if not path.is_file():
                raise ValueError(f"Input path is not a regular file: {raw!r}")
            resolved = path.resolve()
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
