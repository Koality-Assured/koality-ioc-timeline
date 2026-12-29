"""Command-line interface for koality-ioc-timeline."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Sequence

from ioc_timeline import DEFAULT_INGESTED_AT, __version__
from ioc_timeline.envelope import (
    build_envelope,
    build_finding,
    canonical_json,
    normalize_rfc3339_utc,
    serialize_envelope,
    serialize_jsonl,
    sort_findings,
    strict_json_loads,
    validate_envelope,
)
from ioc_timeline.extractor import IOCMatch, extract_iocs_from_record
from ioc_timeline.pack import RulePackError, load_default_rule_pack, load_rule_pack
from ioc_timeline.parsers import SUPPORTED_FORMATS, parse_stream_bytes_with_format
from ioc_timeline.paths import UnsafePathError, expand_inputs, validate_output_path
from ioc_timeline.records import LogRecord

EXIT_OK = 0
EXIT_USAGE_ERROR = 1
EXIT_NO_FINDINGS = 2


def _write_output(target: str, content: str) -> None:
    if target == "-":
        buffer = getattr(sys.stdout, "buffer", None)
        if buffer is not None:
            buffer.write(content.encode("utf-8"))
            buffer.flush()
        else:
            sys.stdout.write(content)
            sys.stdout.flush()
        return
    out_path = validate_output_path(target)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def _cmd_extract(args: argparse.Namespace) -> int:
    try:
        ingested_at = (
            normalize_rfc3339_utc(args.ingested_at)
            if args.ingested_at is not None
            else DEFAULT_INGESTED_AT
        )
    except ValueError as exc:
        print(f"error: invalid --ingested-at timestamp: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    try:
        pack = (
            load_rule_pack(args.pack)
            if args.pack is not None
            else load_default_rule_pack()
        )
    except (RulePackError, UnsafePathError, FileNotFoundError, ValueError) as exc:
        print(f"error: invalid rule pack: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    records_out: str | None = args.records_out
    findings_out: str | None = args.findings_out
    envelope_out: str | None = args.envelope_out

    if records_out is None and findings_out is None and envelope_out is None:
        envelope_out = "-"

    stdout_targets = sum(
        1 for target in (records_out, findings_out, envelope_out) if target == "-"
    )
    if stdout_targets > 1:
        print(
            "error: at most one output flag may write to stdout ('-')",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    for target in (records_out, findings_out, envelope_out):
        if target is not None and target != "-":
            try:
                validate_output_path(target)
            except UnsafePathError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_USAGE_ERROR

    try:
        inputs = expand_inputs(args.inputs)
    except (UnsafePathError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    all_records: list[LogRecord] = []
    all_matches: list[IOCMatch] = []

    for source_path, file_path in inputs:
        if file_path is None:
            raw_bytes = sys.stdin.buffer.read()
        else:
            try:
                raw_bytes = file_path.read_bytes()
            except OSError as exc:
                print(f"error: failed to read {file_path}: {exc}", file=sys.stderr)
                return EXIT_USAGE_ERROR

        parsed = parse_stream_bytes_with_format(
            raw_bytes,
            source_path,
            format_name=args.format,
        )
        for line_number, record in parsed:
            all_records.append(record)
            all_matches.extend(extract_iocs_from_record(record, line_number, pack=pack))

    dedup_counts = Counter((m.ioc_type, m.value) for m in all_matches)
    all_findings: list[dict[str, Any]] = [
        build_finding(
            match,
            ingested_at=ingested_at,
            rule_version=pack.version,
            dedup_count=dedup_counts[(match.ioc_type, match.value)],
        )
        for match in all_matches
    ]

    all_records.sort(key=lambda r: (r.source_path, r.byte_offset))
    sorted_findings = sort_findings(all_findings)
    envelope = build_envelope(
        sorted_findings,
        pack_name=pack.id,
        pack_version=pack.version,
        pack_schema_version=pack.schema_version,
        pack_sha256=pack.sha256,
        pack_engine_compat=pack.engine_compat,
    )

    unparsed_count = sum(1 for rec in all_records if rec.source_format == "unparsed")
    if unparsed_count > 0:
        print(
            f"warning: {unparsed_count} of {len(all_records)} line(s) unparsed",
            file=sys.stderr,
        )

    try:
        if records_out is not None:
            _write_output(
                records_out,
                serialize_jsonl([rec.to_dict() for rec in all_records]),
            )
        if findings_out is not None:
            _write_output(findings_out, serialize_jsonl(sorted_findings))
        if envelope_out is not None:
            _write_output(envelope_out, serialize_envelope(envelope))
    except (UnsafePathError, OSError) as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_OK if sorted_findings else EXIT_NO_FINDINGS


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        if args.envelope_file == "-":
            buffer = getattr(sys.stdin, "buffer", None)
            if buffer is not None:
                raw_text = buffer.read().decode("utf-8")
            else:
                raw_text = sys.stdin.read()
        else:
            path = Path(args.envelope_file)
            if "\x00" in args.envelope_file or not path.is_file():
                print(
                    f"error: envelope file not found: {args.envelope_file!r}",
                    file=sys.stderr,
                )
                return EXIT_USAGE_ERROR
            raw_text = path.read_text(encoding="utf-8")
        data = strict_json_loads(raw_text)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        print(f"error: failed to parse envelope JSON: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    errors = validate_envelope(data)
    if errors:
        for err in errors:
            print(f"error: {err}", file=sys.stderr)
        return EXIT_USAGE_ERROR
    return EXIT_OK


def _cmd_validate_pack(args: argparse.Namespace) -> int:
    try:
        pack = load_rule_pack(args.pack_file, check_compat=True)
    except (RulePackError, UnsafePathError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    _write_output("-", canonical_json(pack.summary_dict()) + "\n")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="koality-ioc-timeline",
        description="Deterministic IOC extraction and forensic timeline builder.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    extract_parser = subparsers.add_parser(
        "extract",
        help="Normalize log lines and extract deterministic IOC findings.",
    )
    extract_parser.add_argument(
        "inputs",
        nargs="+",
        help="Input file paths, glob patterns, or '-' for stdin.",
    )
    extract_parser.add_argument(
        "--records-out",
        default=None,
        help="Write canonical LogRecord JSONL to path (or '-' for stdout).",
    )
    extract_parser.add_argument(
        "--findings-out",
        default=None,
        help="Write normalized Envelope v0 finding JSONL to path (or '-' for stdout).",
    )
    extract_parser.add_argument(
        "--envelope-out",
        default=None,
        help="Write Envelope v0 JSON to path (or '-' for stdout). Default stdout if no output flag is set.",
    )
    extract_parser.add_argument(
        "--format",
        choices=SUPPORTED_FORMATS,
        default="auto",
        help="Input log format parser (default: auto).",
    )
    extract_parser.add_argument(
        "--pack",
        default=None,
        help="Path to a versioned TOML rule pack (default: bundled rules/pack-v1/pack.toml).",
    )
    extract_parser.add_argument(
        "--ingested-at",
        default=None,
        help="Explicit RFC 3339 UTC timestamp for findings.timestamps.ingested_at (default: 1970-01-01T00:00:00Z).",
    )
    extract_parser.set_defaults(func=_cmd_extract)

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate an envelope JSON file against the frozen v0 schema.",
    )
    validate_parser.add_argument(
        "envelope_file",
        help="Path to an envelope JSON file (or '-' for stdin).",
    )
    validate_parser.set_defaults(func=_cmd_validate)

    validate_pack_parser = subparsers.add_parser(
        "validate-pack",
        help="Validate a TOML rule pack and check engine compatibility.",
    )
    validate_pack_parser.add_argument(
        "pack_file",
        help="Path to a TOML rule pack file.",
    )
    validate_pack_parser.set_defaults(func=_cmd_validate_pack)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_USAGE_ERROR
        return code if code == 0 else EXIT_USAGE_ERROR
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
