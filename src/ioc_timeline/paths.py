"""Safe path validation, normalization, and deterministic input globbing."""

from __future__ import annotations

import errno
import glob
import os
import re
import stat
import sys
import tempfile
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Sequence

STDIN_SOURCE = "stdin"
DEFAULT_MAX_INPUT_BYTES = 100 * 1024 * 1024  # 100 MiB
_GLOB_CHARS = frozenset("*?[")
_FILE_ATTRIBUTE_REPARSE_POINT = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
_MACOS_SYSTEM_ALIASES = frozenset({"/var", "/tmp", "/etc"})
_DRIVE_RELATIVE_RE = re.compile(r"\A[A-Za-z]:(?![\\/])")
_DRIVE_ABS_PREFIX_RE = re.compile(r"\A[A-Za-z]:[\\/]")
_RESERVED_DOS_NAMES = frozenset(
    {
        "CON",
        "CONIN$",
        "CONOUT$",
        "CLOCK$",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
    }
)


class UnsafePathError(ValueError):
    """Raised when an input, source, pack, or output path fails safety validation."""


def _reject_null_bytes(raw: str, label: str) -> None:
    """Reject literal/percent-encoded null bytes and unsafe Unicode control/format chars."""
    if "\x00" in raw or "\x00" in urllib.parse.unquote(raw):
        raise UnsafePathError(f"{label} must not contain null bytes: {raw!r}")
    for ch in raw:
        code = ord(ch)
        if code in (0x2028, 0x2029):
            raise UnsafePathError(
                f"{label} must not contain line/paragraph separator U+{code:04X}: {raw!r}"
            )
        cat = unicodedata.category(ch)
        if cat in ("Cc", "Cf", "Cs"):
            raise UnsafePathError(
                f"{label} must not contain unsafe Unicode char U+{code:04X} ({cat}): {raw!r}"
            )


def _reject_trailing_separator(raw: str, label: str) -> None:
    """Reject trailing '/' or '\\' on file paths."""
    if raw.endswith(("/", "\\")):
        raise UnsafePathError(f"{label} must not end with a path separator: {raw!r}")


def _reject_reserved_dos_names(raw: str, label: str) -> None:
    """Reject reserved DOS device names (NUL, CON, PRN, AUX, COM1-9, LPT1-9) in any segment."""
    normalized = raw.replace("\\", "/")
    if _DRIVE_ABS_PREFIX_RE.match(raw):
        normalized = normalized[3:]
    for segment in normalized.split("/"):
        if not segment or segment in (".", ".."):
            continue
        cleaned = segment.rstrip(" .")
        stem = cleaned.split(".", 1)[0].rstrip(" ").upper()
        if stem in _RESERVED_DOS_NAMES:
            raise UnsafePathError(
                f"{label} must not use reserved DOS device name {segment!r}: {raw!r}"
            )


def _reject_windows_quirks(raw: str, label: str) -> None:
    """Reject Windows drive-relative, rooted-without-drive, ADS, and trailing dot/space segments."""
    if _DRIVE_RELATIVE_RE.match(raw):
        raise UnsafePathError(f"{label} must not be drive-relative: {raw!r}")
    if os.name == "nt":
        if raw.startswith(("/", "\\")) and not raw.startswith(("\\\\", "//")):
            raise UnsafePathError(
                f"{label} must not be rooted without a drive letter on Windows: {raw!r}"
            )
        remainder = raw[3:] if _DRIVE_ABS_PREFIX_RE.match(raw) else raw
        if ":" in remainder:
            raise UnsafePathError(
                f"{label} must not contain NTFS alternate data stream colon: {raw!r}"
            )
        for segment in remainder.replace("\\", "/").split("/"):
            if not segment or segment in (".", ".."):
                continue
            if segment.endswith((" ", ".")):
                raise UnsafePathError(
                    f"{label} must not contain segment with trailing space or dot on Windows: {segment!r}"
                )
    _reject_reserved_dos_names(raw, label)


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


def _assert_no_link_ancestors_single(
    path: Path,
    *,
    label: str,
    stop_at: Path | None = None,
) -> None:
    """Walk one path chain rejecting symlinks/NTFS junctions up to ``stop_at`` or root."""
    current = path
    visited: set[str] = set()
    while True:
        key = str(current)
        if key in visited:
            break
        visited.add(key)
        if stop_at is not None and current == stop_at:
            break
        if current == current.parent:
            break
        if (
            sys.platform == "darwin"
            and key in _MACOS_SYSTEM_ALIASES
            and current != path
        ):
            current = current.parent
            continue
        if _is_link_or_reparse_point(current):
            raise UnsafePathError(
                f"{label} traverses symlink or NTFS junction: {current!r}"
            )
        current = current.parent


def _iter_raw_prefixes(raw: str, *, base: Path | None) -> list[Path]:
    """Build non-collapsed path prefixes directly from raw segments before normpath."""
    prefixes: list[Path] = []
    if _DRIVE_ABS_PREFIX_RE.match(raw):
        prefix = Path(raw[:3])
        rest = raw[3:]
    elif raw.startswith("/"):
        prefix = Path("/")
        rest = raw[1:]
    else:
        prefix = base if base is not None else Path.cwd()
        rest = raw

    current = prefix
    for part in rest.replace("\\", "/").split("/"):
        if not part or part == ".":
            continue
        # Join string verbatim without collapsing '..' so Win32/POSIX
        # non-collapsed prefixes like 'junc_dir/../outside' are probed directly.
        current_str = str(current)
        sep = "" if current_str.endswith(("/", "\\")) else os.sep
        current = Path(f"{current_str}{sep}{part}")
        prefixes.append(current)
    return prefixes


def _assert_no_link_ancestors(
    path: Path,
    *,
    label: str,
    stop_at: Path | None = None,
    raw: str | None = None,
) -> None:
    """Reject symlinks and NTFS junctions on BOTH non-collapsed and normpath prefixes.

    Checking both forms blocks ``junc_dir\\..\\outside`` (caught by non-collapsed walk)
    and Win32 ``no_such_dir\\..\\junc_dir\\file`` (caught by normpath-collapsed walk).
    """
    abs_stop = (
        Path(os.path.normpath(os.path.abspath(str(stop_at))))
        if stop_at is not None
        else None
    )

    if raw is not None:
        raw_base = (
            abs_stop if (abs_stop is not None and not Path(raw).is_absolute()) else None
        )
        for prefix in _iter_raw_prefixes(raw, base=raw_base):
            if _is_link_or_reparse_point(prefix):
                raise UnsafePathError(
                    f"{label} traverses symlink or NTFS junction: {prefix!r}"
                )

    norm_path = Path(os.path.normpath(os.path.abspath(str(path))))
    _assert_no_link_ancestors_single(norm_path, label=label, stop_at=abs_stop)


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
    _reject_trailing_separator(raw, "Output path")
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
        _assert_no_link_ancestors(
            anchored, label="Output path", stop_at=effective_base, raw=raw
        )
    else:
        _assert_no_link_ancestors(candidate, label="Output path", raw=raw)
    return candidate


def validate_pack_path(raw: str, *, base_dir: Path | None = None) -> Path:
    """Validate a CLI rule-pack path against traversal, UNC, null-byte, and link attacks."""
    if not raw or not raw.strip():
        raise UnsafePathError("Pack path must not be empty")
    _reject_null_bytes(raw, "Pack path")
    _reject_trailing_separator(raw, "Pack path")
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
        _assert_no_link_ancestors(
            anchored, label="Pack path", stop_at=effective_base, raw=raw
        )
    else:
        anchored = candidate
        _assert_no_link_ancestors(anchored, label="Pack path", raw=raw)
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
    _reject_trailing_separator(raw, "Source path")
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
                    anchored, label="Source path", stop_at=base_resolved, raw=raw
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
        _reject_trailing_separator(raw, "Input path")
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
                    _assert_no_link_ancestors(path, label="Input path", raw=str(path))
                else:
                    _assert_no_link_ancestors(
                        path,
                        label="Input path",
                        stop_at=effective_base,
                        raw=str(path),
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
                    anchored, label="Input path", stop_at=effective_base, raw=raw
                )
            else:
                anchored = path
                _assert_no_link_ancestors(anchored, label="Input path", raw=raw)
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


def safe_read_bytes(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_INPUT_BYTES,
    label: str = "Input file",
) -> bytes:
    """Safely read a regular file via a single fd with symlink/identity/size checks.

    Verifies pre-open ``lstat`` (not symlink/reparse point, regular file), opens with
    ``O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY``, confirms ``fstat`` regular file
    and matching ``(st_dev, st_ino)``, and performs a chunked size-capped read.
    """
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise UnsafePathError(
            f"{label} could not be accessed: {path!r}: {exc}"
        ) from exc

    if stat.S_ISLNK(lst.st_mode):
        raise UnsafePathError(f"{label} must not be a symlink: {path!r}")
    if os.name == "nt" and (
        getattr(lst, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise UnsafePathError(f"{label} must not be an NTFS reparse point: {path!r}")
    if not stat.S_ISREG(lst.st_mode):
        raise UnsafePathError(f"{label} is not a regular file: {path!r}")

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
            raise UnsafePathError(f"{label} must not be a symlink: {path!r}") from exc
        raise UnsafePathError(f"Failed to open {label} {path!r}: {exc}") from exc

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise UnsafePathError(f"{label} is not a regular file: {path!r}")
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise UnsafePathError(
                f"{label} changed during open (device/inode mismatch): {path!r}"
            )
        if fst.st_size > max_bytes:
            raise ValueError(
                f"{label} exceeds maximum file size ({max_bytes} bytes): {path!r}"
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
            raise ValueError(
                f"{label} exceeds maximum file size ({max_bytes} bytes): {path!r}"
            )
        return b"".join(chunks)
    finally:
        os.close(fd)


def _normalize_windows_segments(path_str: str) -> str:
    """Strip Windows-ignored trailing dots/spaces per segment for collision defense-in-depth."""
    if os.name != "nt":
        return path_str
    prefix = ""
    rest = path_str
    if _DRIVE_ABS_PREFIX_RE.match(path_str):
        prefix = path_str[:3]
        rest = path_str[3:]
    segments = [
        seg if seg in ("", ".", "..") else seg.rstrip(" .")
        for seg in rest.replace("/", "\\").split("\\")
    ]
    return prefix + "\\".join(segments)


def _same_file_target(a: Path, b: Path) -> bool:
    """Return True if two paths refer to the same file via realpath or samestat."""
    norm_a = _normalize_windows_segments(os.path.normcase(os.path.realpath(str(a))))
    norm_b = _normalize_windows_segments(os.path.normcase(os.path.realpath(str(b))))
    if norm_a == norm_b:
        return True
    try:
        sa = os.lstat(a)
        sb = os.lstat(b)
    except OSError:
        return False
    return os.path.samestat(sa, sb)


def check_output_collisions(
    output_targets: Sequence[tuple[str, Path]],
    *,
    input_paths: Sequence[Path] = (),
) -> None:
    """Reject duplicate output paths or outputs that would overwrite an input file."""
    for i in range(len(output_targets)):
        label_a, path_a = output_targets[i]
        for j in range(i + 1, len(output_targets)):
            label_b, path_b = output_targets[j]
            if _same_file_target(path_a, path_b):
                raise UnsafePathError(
                    f"Output collision between {label_a} ({path_a}) and {label_b} ({path_b})"
                )
        for in_path in input_paths:
            if _same_file_target(path_a, in_path):
                raise UnsafePathError(
                    f"Output {label_a} ({path_a}) must not overwrite input file ({in_path})"
                )


def atomic_write_text(
    target: str | Path,
    content: str,
    *,
    base_dir: Path | None = None,
) -> Path:
    """Atomically write UTF-8 LF text with target lstat probing and mode preservation."""
    validated = validate_output_path(str(target), base_dir=base_dir)
    if base_dir is not None and not validated.is_absolute():
        abs_target = base_dir.resolve() / validated
    else:
        abs_target = Path(os.path.abspath(str(validated)))

    existing_mode: int | None = None
    try:
        st = os.lstat(abs_target)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise UnsafePathError(
            f"Output path could not be probed: {target!r}: {exc}"
        ) from exc

    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise UnsafePathError(f"Output path must not be a symlink: {target!r}")
        if os.name == "nt" and (
            getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise UnsafePathError(
                f"Output path must not be an NTFS reparse point: {target!r}"
            )
        if not stat.S_ISREG(st.st_mode):
            raise UnsafePathError(f"Output path is not a regular file: {target!r}")
        existing_mode = stat.S_IMODE(st.st_mode)

    abs_target.parent.mkdir(parents=True, exist_ok=True)
    _assert_no_link_ancestors(
        abs_target.parent,
        label="Output directory",
        stop_at=base_dir.resolve()
        if (base_dir is not None and not validated.is_absolute())
        else None,
    )

    data = content.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        dir=str(abs_target.parent),
        prefix=f".{abs_target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        if existing_mode is not None and hasattr(os, "fchmod"):
            os.fchmod(fd, existing_mode)
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_path, abs_target)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return abs_target
