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
from ioc_timeline.macb import (
    MacbParseError,
    detect_macb_format,
    parse_l2tcsv_bytes,
    parse_tln_bytes,
)
from ioc_timeline.pack import RulePackError, load_default_rule_pack, load_rule_pack
from ioc_timeline.parsers import SUPPORTED_FORMATS, parse_stream_bytes_with_format
from ioc_timeline.paths import (
    DEFAULT_MAX_INPUT_BYTES,
    UnsafePathError,
    atomic_write_text,
    check_output_collisions,
    expand_inputs,
    normalize_source_path,
    safe_read_bytes,
    validate_output_path,
)
from ioc_timeline.records import LogRecord
from ioc_timeline.timeline import (
    SkewAnchor,
    TimelineError,
    TimelineEvent,
    build_timeline_metadata,
    compute_clock_skew_map,
    event_from_log_record,
    event_from_macb_record,
    merge_and_sort_events,
    parse_skew_anchor_spec,
    parse_source_offset_spec,
    serialize_timeline_csv,
    serialize_timeline_jsonl,
)

EXIT_OK = 0
EXIT_USAGE_ERROR = 1
EXIT_NO_FINDINGS = 2

TIMELINE_FORMATS: tuple[str, ...] = (*SUPPORTED_FORMATS, "l2tcsv", "tln")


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
    atomic_write_text(target, content)


def _read_stdin_bytes_capped(max_bytes: int = DEFAULT_MAX_INPUT_BYTES) -> bytes:
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        raw = buffer.read(max_bytes + 1)
    else:
        raw = sys.stdin.read(max_bytes + 1).encode("utf-8")
    if len(raw) > max_bytes:
        raise ValueError(f"stdin exceeds maximum input size ({max_bytes} bytes)")
    return raw


def _cmd_extract(args: argparse.Namespace) -> int:
    try:
        ingested_at = (
            normalize_rfc3339_utc(args.ingested_at)
            if args.ingested_at is not None
            else DEFAULT_INGESTED_AT
        )
    except (ValueError, OverflowError) as exc:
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

    named_outputs: list[tuple[str, Path]] = []
    for label, target in (
        ("--records-out", records_out),
        ("--findings-out", findings_out),
        ("--envelope-out", envelope_out),
    ):
        if target is not None and target != "-":
            try:
                named_outputs.append((label, validate_output_path(target)))
            except UnsafePathError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_USAGE_ERROR

    try:
        inputs = expand_inputs(args.inputs)
        check_output_collisions(
            named_outputs,
            input_paths=[fp for _, fp in inputs if fp is not None],
        )
    except (UnsafePathError, FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    all_records: list[LogRecord] = []
    all_matches: list[IOCMatch] = []

    for source_path, file_path in inputs:
        try:
            raw_bytes = (
                _read_stdin_bytes_capped()
                if file_path is None
                else safe_read_bytes(file_path)
            )
        except (UnsafePathError, OSError, ValueError) as exc:
            print(
                f"error: failed to read {file_path or 'stdin'}: {exc}", file=sys.stderr
            )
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


def _cmd_timeline(args: argparse.Namespace) -> int:
    if not args.inputs and not args.l2tcsv and not args.tln:
        print(
            "error: at least one input path, '-', --l2tcsv, or --tln is required",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    jsonl_out: str | None = args.timeline_jsonl
    csv_out: str | None = args.timeline_csv
    metadata_out: str | None = args.metadata_out

    if jsonl_out is None and csv_out is None and metadata_out is None:
        jsonl_out = "-"

    stdout_targets = sum(
        1 for target in (jsonl_out, csv_out, metadata_out) if target == "-"
    )
    if stdout_targets > 1:
        print(
            "error: at most one output flag may write to stdout ('-')",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR

    named_outputs: list[tuple[str, Path]] = []
    for label, target in (
        ("--timeline-jsonl", jsonl_out),
        ("--timeline-csv", csv_out),
        ("--metadata-out", metadata_out),
    ):
        if target is not None and target != "-":
            try:
                named_outputs.append((label, validate_output_path(target)))
            except UnsafePathError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return EXIT_USAGE_ERROR

    try:
        # Collect (source_path, resolved_path_or_none, forced_format) entries.
        resolved_inputs: list[tuple[str, Path | None, str]] = []
        seen_real: dict[str, str] = {}

        def _add_entries(raw_specs: Sequence[str], forced_format: str) -> None:
            for src, fp in expand_inputs(raw_specs):
                key = "stdin" if fp is None else str(fp)
                if key in seen_real:
                    if seen_real[key] != forced_format:
                        raise TimelineError(
                            f"Input {src!r} specified multiple times with conflicting formats"
                        )
                    continue
                seen_real[key] = forced_format
                resolved_inputs.append((src, fp, forced_format))

        if args.inputs:
            _add_entries(args.inputs, args.format)
        if args.l2tcsv:
            _add_entries(args.l2tcsv, "l2tcsv")
        if args.tln:
            _add_entries(args.tln, "tln")

        check_output_collisions(
            named_outputs,
            input_paths=[fp for _, fp, _ in resolved_inputs if fp is not None],
        )

        # Parse and normalize clock-skew specifications.
        base_dir = Path.cwd()
        explicit_offsets: dict[str, int] = {}
        for spec in args.source_offset or ():
            raw_src, offset_us = parse_source_offset_spec(spec)
            norm_src = (
                "stdin"
                if raw_src in ("-", "stdin")
                else normalize_source_path(raw_src, base_dir=base_dir)
            )
            if norm_src in explicit_offsets:
                raise TimelineError(
                    f"Duplicate --source-offset for source {norm_src!r}"
                )
            explicit_offsets[norm_src] = offset_us

        anchors: list[SkewAnchor] = []
        for spec in args.skew_anchor or ():
            anchor = parse_skew_anchor_spec(spec)
            norm_src = (
                "stdin"
                if anchor.source_path in ("-", "stdin")
                else normalize_source_path(anchor.source_path, base_dir=base_dir)
            )
            anchors.append(
                SkewAnchor(
                    source_path=norm_src,
                    observed_utc=anchor.observed_utc,
                    reference_utc=anchor.reference_utc,
                    offset_us=anchor.offset_us,
                )
            )

        skew_map = compute_clock_skew_map(
            [src for src, _, _ in resolved_inputs],
            explicit_offsets=explicit_offsets,
            anchors=anchors,
        )

        apply_skew = bool(args.apply_skew)
        events: list[TimelineEvent] = []
        log_record_count = 0
        unparsed_count = 0

        for source_path, file_path, fmt in resolved_inputs:
            raw_bytes = (
                _read_stdin_bytes_capped()
                if file_path is None
                else safe_read_bytes(file_path)
            )
            skew = skew_map[source_path]
            effective_fmt = fmt
            if fmt == "auto":
                detected_macb = detect_macb_format(raw_bytes)
                if detected_macb is not None:
                    effective_fmt = detected_macb

            if effective_fmt == "l2tcsv":
                macb_records = parse_l2tcsv_bytes(raw_bytes, source_path)
                for rec in macb_records:
                    events.append(
                        event_from_macb_record(rec, skew=skew, apply_skew=apply_skew)
                    )
            elif effective_fmt == "tln":
                macb_records = parse_tln_bytes(raw_bytes, source_path)
                for rec in macb_records:
                    events.append(
                        event_from_macb_record(rec, skew=skew, apply_skew=apply_skew)
                    )
            else:
                parsed_logs = parse_stream_bytes_with_format(
                    raw_bytes, source_path, format_name=effective_fmt
                )
                for line_number, log_rec in parsed_logs:
                    log_record_count += 1
                    if log_rec.source_format == "unparsed":
                        unparsed_count += 1
                    events.append(
                        event_from_log_record(
                            log_rec,
                            line_number,
                            skew=skew,
                            apply_skew=apply_skew,
                        )
                    )

        sorted_events = merge_and_sort_events(events)
        metadata = build_timeline_metadata(
            sorted_events,
            skew_map=skew_map,
            apply_skew=apply_skew,
        )
    except (
        MacbParseError,
        TimelineError,
        UnsafePathError,
        FileNotFoundError,
        OSError,
        UnicodeDecodeError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    if unparsed_count > 0:
        print(
            f"warning: {unparsed_count} of {log_record_count} log line(s) unparsed",
            file=sys.stderr,
        )

    try:
        if jsonl_out is not None:
            _write_output(jsonl_out, serialize_timeline_jsonl(sorted_events, metadata))
        if csv_out is not None:
            _write_output(csv_out, serialize_timeline_csv(sorted_events))
        if metadata_out is not None:
            _write_output(metadata_out, serialize_envelope(metadata))
    except (UnsafePathError, OSError) as exc:
        print(f"error: failed to write output: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR

    return EXIT_OK if sorted_events else EXIT_NO_FINDINGS


def _cmd_validate(args: argparse.Namespace) -> int:
    try:
        if args.envelope_file == "-":
            raw_text = _read_stdin_bytes_capped().decode("utf-8")
        else:
            if "\x00" in args.envelope_file:
                print(
                    f"error: envelope file not found: {args.envelope_file!r}",
                    file=sys.stderr,
                )
                return EXIT_USAGE_ERROR
            path = Path(args.envelope_file)
            if not path.is_file():
                print(
                    f"error: envelope file not found: {args.envelope_file!r}",
                    file=sys.stderr,
                )
                return EXIT_USAGE_ERROR
            raw_text = safe_read_bytes(path, label="Envelope file").decode("utf-8")
        data = strict_json_loads(raw_text)
    except (
        UnsafePathError,
        OSError,
        UnicodeDecodeError,
        ValueError,
        TypeError,
        OverflowError,
        RecursionError,
    ) as exc:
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

    timeline_parser = subparsers.add_parser(
        "timeline",
        help="Merge logs with plaso l2tcsv/TLN evidence and report clock skew.",
    )
    timeline_parser.add_argument(
        "inputs",
        nargs="*",
        help="Input log, plaso l2tcsv, or TLN paths, globs, or '-' for stdin.",
    )
    timeline_parser.add_argument(
        "--l2tcsv",
        action="append",
        default=[],
        help="Explicit plaso 17-column l2tcsv CSV file (repeatable).",
    )
    timeline_parser.add_argument(
        "--tln",
        action="append",
        default=[],
        help="Explicit 5-column pipe-delimited TLN file (repeatable).",
    )
    timeline_parser.add_argument(
        "--format",
        choices=TIMELINE_FORMATS,
        default="auto",
        help="Input parser for positional inputs (default: auto).",
    )
    timeline_parser.add_argument(
        "--timeline-jsonl",
        default=None,
        help="Write timeline JSONL (metadata row + events) to path or '-' (default stdout if no output flag is set).",
    )
    timeline_parser.add_argument(
        "--timeline-csv",
        default=None,
        help="Write formula-safe timeline CSV to path or '-'.",
    )
    timeline_parser.add_argument(
        "--metadata-out",
        default=None,
        help="Write standalone timeline metadata JSON (including clock-skew offsets) to path or '-'.",
    )
    timeline_parser.add_argument(
        "--source-offset",
        action="append",
        default=[],
        metavar="SOURCE=SECONDS",
        help="Explicit per-source clock-skew offset in seconds (adjusted = normalized + offset). Repeatable.",
    )
    timeline_parser.add_argument(
        "--skew-anchor",
        action="append",
        default=[],
        metavar="SOURCE=OBSERVED_UTC@REFERENCE_UTC",
        help="Anchor pair to compute per-source skew (offset = reference - observed; median across anchors). Repeatable.",
    )
    timeline_parser.add_argument(
        "--apply-skew",
        action="store_true",
        help="Sort timeline using adjusted UTC timestamps instead of unadjusted UTC (raw timestamps always retained).",
    )
    timeline_parser.set_defaults(func=_cmd_timeline)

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
    try:
        return int(args.func(args))
    except (ValueError, TypeError, OverflowError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
