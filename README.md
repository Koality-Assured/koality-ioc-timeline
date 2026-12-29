<div align="center">

![Koality IOC Timeline Banner](assets/koality-ioc-timeline-banner.svg)

# Koality IOC Timeline

<p align="center">
  <img src="assets/koality-ioc-timeline-logo.svg" alt="Koality IOC Timeline Logo" width="128" height="128" />
</p>

**Deterministic IOC extraction and forensic timeline builder.**

[![CI](https://github.com/Koality-Assured/koality-ioc-timeline/actions/workflows/ci.yml/badge.svg)](https://github.com/Koality-Assured/koality-ioc-timeline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python >=3.11](https://img.shields.io/badge/python-%3E%3D3.11-blue.svg)](pyproject.toml)
[![Domain: Security](https://img.shields.io/badge/domain-security-blueviolet.svg)](https://github.com/Koality-Assured/koality-ioc-timeline)
[![Conventional Commits](https://img.shields.io/badge/Conventional%20Commits-1.0.0-yellow.svg)](https://conventionalcommits.org)

</div>

---

## Status: Slices 0, 1, 2 & 3 (Core IOC Extractor + Rule Packs & URL/UA + Multi-Format Parsers + Timeline Merge & Clock Skew)

This repository implements **Slice 0**, **Slice 1**, **Slice 2**, and **Slice 3** of `koality-ioc-timeline`:

- **Versioned TOML rule packs** (`--pack <path>`, default bundled [`rules/pack-v1/pack.toml`](rules/pack-v1/pack.toml)):
  - Strictly validated TOML schema (`schema_version = "1"`, `id`, `version`, `engine_compat` SemVer range, `[enabled_types]`, `[context]`, `[exclusions]`) separate from engine code.
  - Fails closed (exit code `1`) on incompatible `engine_compat`, unknown/missing keys, invalid TOML, excessive nesting depth (`> 16`), oversize files (`> 1 MiB`), invalid UTF-8, or symlink/NTFS junction ancestors.
  - Records exact raw-file SHA-256 checksum and pack metadata in output Envelope v0 (`pack: {name, version}` and `ext_ioc_pack_*`).
  - Standalone validation via `koality-ioc-timeline validate-pack <path>`.

- **Canonical `LogRecord` normalizer** (`--records-out`): parses stdin or file paths/globs byte-accurately into deterministic JSONL with `schema_version`, `raw_line`, `normalized_message`, `source_format`, `source_path`, `byte_offset`, `raw_timestamp`, `normalized_utc_timestamp`, and `precision`. Naive timestamps without a timezone and RFC 3164 timestamps without a year are preserved in `raw_timestamp` with `normalized_utc_timestamp: null`.
- **Multi-format parser registry** (`--format {auto,raw,jsonl,logfmt,syslog,cef,leef}`, default `auto`):
  - **JSON-lines (`jsonl`)** — strict RFC 8259 line parser rejecting `NaN`/`Infinity`, non-finite floats (`1e999`), duplicate object keys, lone UTF-16 surrogates, and excessive nesting depth (falls back to `unparsed` per bad line without crashing). Extracts timestamp (`timestamp`/`ts`/`time`/`@timestamp`) and message (`msg`/`message`, else canonical compact JSON).
  - **logfmt (`logfmt`)** — linear key=value lexer supporting quoted strings with escapes, spaces inside quotes, and bare boolean flags. Extracts `ts`/`time`/`timestamp` and `msg`/`message`.
  - **Syslog RFC 5424 (`syslog_rfc5424`)** — validates PRI (`0–191`), version `1`, RFC 3339 or `-` timestamp, and `STRUCTURED-DATA` (with escaped `\]`/`\"`), stripping optional UTF-8 BOM from messages.
  - **Syslog RFC 3164 (`syslog_rfc3164`)** — validates PRI (`0–191`) and `Mmm dd hh:mm:ss` calendar dates (including space-padded single-digit days) without silently inventing a year (`normalized_utc_timestamp: null`, `precision: "second"`).
  - **CEF (`cef`)** — best-effort `CEF:0|...` line mode with escaped pipe (`\|`) handling, optional timestamp/host prefix, and extension `key=value` parsing.
  - **LEEF 1.0/2.0 (`leef`)** — best-effort line mode supporting tab-delimited LEEF 1.0 and custom/hex delimiters (`^`, `0x7C`, empty = tab) in LEEF 2.0.
  - **Unparsed passthrough (`unparsed`)** — lines that do not match any parser (or fail the selected `--format`) pass through unchanged as raw records flagged `source_format = "unparsed"`, still run through IOC extraction, and emit a summary warning on stderr without dropping data.
  - **Raw passthrough (`--format raw`)** — Slice 0 byte-accurate raw line mode (`source_format = "raw"`).
- **Deterministic core IOC extractor**: strictly linear, non-backtracking token scanners for:
  - **IPv4** — strict decimal octets `0–255` (no leading zeros), validated with stdlib `ipaddress.IPv4Address`, rejecting versions like `v1.2.3.4` and overlong dotted numbers like `1.2.3.4.5`.
  - **IPv6** — validated and RFC 5952-normalized via stdlib `ipaddress.IPv6Address` (including bracketed `[addr]:port` and IPv4-mapped `::ffff:192.0.2.x` without double-reporting the embedded IPv4); rejects bare `::`, `HH:MM:SS` times, and MAC addresses.
  - **Domains** — bounded RFC-shaped ASCII labels (`1–63` chars, total `<= 253`), strictly alphabetic TLD (`2–24` chars) rejecting bare versions (`1.2.3`) and unambiguous non-domain file extensions (`.log`, `.json`, `.yaml`, `.txt`, `.csv`, etc.). Real gTLDs/ccTLDs (such as `.io`, `.app`, `.dev`, `.zip`, `.md`, `.py`, `.sh`) are intentionally preserved. Normalized lowercase.
  - **Hashes** — word-boundary anchored **MD5** (32 hex), **SHA-1** (40 hex), and **SHA-256** (64 hex), normalized lowercase.
  - **URLs** — bounded linear-time `http://`, `https://`, and `ftp://` scanner validated via `urllib.parse.urlsplit` (IPv4, RFC 5952 IPv6 literals, valid domain labels, port range `1–65535`, max `2048` chars, trailing sentence punctuation/unbalanced delimiter trimming). Scheme and host are lowercased while path/query/fragment case is preserved.
  - **User-Agents** — bounded linear-time extractor (`3–512` printable ASCII chars) for explicit keys/headers (`user_agent`, `user-agent`, `userAgent`, `http_user_agent`, `requestClientApplication`, `client_ua`, `request_user_agent`, `ua`), HTTP `User-Agent:` headers, and quoted Common/Combined Log Format agents. Product versions inside UA strings (e.g. `Chrome/120.0.0.0`) are never misclassified as IPv4.
- **Capture context & dedup counts** — each finding carries bounded single-line surrounding text (`ext_ioc_context`, configured by `context.span_chars`) and per-IOC occurrence count across the run (`ext_ioc_dedup_count`), while preserving per-occurrence lineage and deterministic `finding_id`.
- **Dual findings outputs**:
  - **Koality Findings Envelope v0 JSON** (`--envelope-out`, or stdout by default), validated against the vendored frozen schema [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`), carrying `ext_ioc_type`, `ext_ioc_value`, `ext_ioc_byte_offset`, `ext_ioc_line_byte_offset`, `ext_ioc_context`, `ext_ioc_dedup_count`, and top-level `ext_ioc_pack_*` metadata.
  - **Findings JSONL** (`--findings-out`): one deterministic canonical Envelope v0 finding dict per line.
- **Path safety & atomic I/O**: rejects null bytes (raw and percent-decoded), `..` traversal segments, UNC/network paths, trailing separators, Windows drive-relative/rooted-without-drive/ADS paths, reserved DOS device names (`NUL`/`CON`/`PRN`/`AUX`/`COM1–9`/`LPT1–9`), unsafe Unicode (`Cc`/`Cf`/`Cs`/`U+2028`/`U+2029`), and symlink/NTFS junction ancestors across both non-collapsed and `normpath`-collapsed prefixes. Reads use single-descriptor `os.open` (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_BINARY`) with `lstat`/`fstat` `(st_dev, st_ino)` checks and size caps; writes are atomic (`mkstemp` + `os.fsync` + `os.replace`) with output-collision checks and POSIX `os.fchmod` mode preservation.
- **Timeline merge, plaso `l2tcsv`/TLN ingest & clock-skew reporting (`timeline` subcommand)**:
  - Ingests filesystem MACB evidence via **plaso `l2tcsv`** (exact 17-column headered CSV, RFC 4180 bounded reader with 64 KiB field cap, 1M row cap, strict column count, no NUL/bare CR, `OverflowError`-safe UTC conversion, ambiguous timezones left unguessed) and **TLN** (headerless 5-column pipe-delimited `Time|Source|Host|User|Description`, pure integer epoch arithmetic safe on Windows and POSIX).
  - Merges log-derived events with filesystem MACB evidence into a single deterministic timeline sorted by `(has_timestamp, epoch_microseconds, source_path, byte_offset, line_number, event_id)`.
  - **Clock-skew handling (`anchor-or-explicit-v1`)**: accepts `--source-offset SOURCE=SECONDS` or `--skew-anchor SOURCE=OBSERVED_UTC@REFERENCE_UTC` (exact integer microsecond median across multiple anchors per source; sign convention `adjusted_utc = normalized_utc + offset_seconds`). Raw timestamps (`raw_timestamp`) and unadjusted UTC (`normalized_utc_timestamp`) are **always retained verbatim**; offsets are always reported in metadata (`clock_skew.sources`). Report-only is the default; `--apply-skew` explicitly switches sort ordering to `adjusted_utc_timestamp`.
  - **Outputs**: timeline JSONL (`--timeline-jsonl`, metadata header row + event rows), formula-injection-neutralized timeline CSV (`--timeline-csv`, prefixing `=`, `+`, `-`, `@`, `\t`, `\r` while keeping validated numeric columns round-trippable), and optional standalone metadata JSON (`--metadata-out`).
- **Zero network calls and zero LLM calls**.

Capabilities planned for **Slices 4–7** (pivot CSV, offline feed snapshots, container cross-build determinism gate, optional STIX 2.1 export) are **not implemented yet** — see [Roadmap](#roadmap) below.

## Install

Requires Python 3.11+.

```bash
git clone https://github.com/Koality-Assured/koality-ioc-timeline.git
cd koality-ioc-timeline
python -m pip install -e ".[dev]"
```

## CLI Usage

```bash
# Extract IOCs from files or globs and emit Envelope v0 JSON to stdout
koality-ioc-timeline extract logs/app.log
koality-ioc-timeline extract "logs/**/*.log" --envelope-out out/envelope.json

# Read from stdin
cat logs/app.log | koality-ioc-timeline extract - --envelope-out -

# Emit canonical LogRecord JSONL, findings JSONL, and Envelope v0 JSON together
koality-ioc-timeline extract logs/app.log \
  --records-out out/records.jsonl \
  --findings-out out/findings.jsonl \
  --envelope-out out/envelope.json

# Auto-detect JSON-lines/logfmt/syslog/CEF/LEEF fixtures (or force a format)
koality-ioc-timeline extract tests/fixtures/sample.jsonl tests/fixtures/sample.logfmt \
  --records-out out/records.jsonl \
  --envelope-out out/envelope.json
koality-ioc-timeline extract logs/app.log --format raw

# Stamp an explicit RFC 3339 UTC ingestion timestamp
koality-ioc-timeline extract logs/app.log --ingested-at 2026-12-28T12:00:00Z

# Run with an explicit versioned TOML rule pack (or validate a pack standalone)
koality-ioc-timeline extract logs/app.log --pack rules/pack-v1/pack.toml
koality-ioc-timeline validate-pack rules/pack-v1/pack.toml

# Validate an envelope JSON file against the frozen v0 schema
koality-ioc-timeline validate out/envelope.json

# Merge log events with plaso l2tcsv and TLN exports (report-only skew offset)
koality-ioc-timeline timeline logs/app.log \
  --l2tcsv fs/plaso.l2tcsv \
  --tln fs/events.tln \
  --source-offset fs/plaso.l2tcsv=-300 \
  --timeline-jsonl out/timeline.jsonl \
  --timeline-csv out/timeline.csv

# Compute skew from anchor pairs and opt in to sorting by adjusted UTC
koality-ioc-timeline timeline logs/app.log \
  --l2tcsv fs/plaso.l2tcsv \
  --skew-anchor fs/plaso.l2tcsv=2026-12-28T10:06:00Z@2026-12-28T10:01:00Z \
  --apply-skew \
  --timeline-jsonl out/timeline.jsonl \
  --timeline-csv out/timeline.csv \
  --metadata-out out/timeline-meta.json
```

`python -m ioc_timeline.cli` accepts the same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (`extract`: one or more IOC findings emitted, even with `unparsed` lines; `timeline`: one or more timeline events emitted; `validate` / `validate-pack`: valid) |
| `1` | Usage or validation error (bad CLI args, invalid `--format`, invalid/incompatible `--pack`, missing/unmatched input, unsafe path/traversal/UNC/DOS device/trailing dot-or-space/junction escape, output collision, invalid `l2tcsv`/`tln` format or header/columns, invalid skew offset/anchor, overflow in `--apply-skew`, invalid `--ingested-at`, or schema/pack validation failure) |
| `2` | Empty result (`extract`: zero IOCs extracted; `timeline`: zero events emitted; requested outputs are still written — JSONL metadata row / CSV header row for `timeline`) |

Whenever one or more lines fall back to `source_format = "unparsed"`, the CLI prints a deterministic summary count to `stderr` (`warning: <N> of <M> line(s) unparsed`) while keeping `stdout` strictly UTF-8 LF JSON/JSONL. Unparsed lines are never dropped silently and still pass through IOC extraction.

## Output Contracts

### `LogRecord` JSONL (schema version `"0"`)

| Field | Type | Notes |
| --- | --- | --- |
| `schema_version` | `"0"` | Record schema version constant. |
| `raw_line` | string | Original decoded UTF-8 line without trailing `\r`/`\n`. |
| `normalized_message` | string | Control chars stripped, whitespace runs collapsed to single spaces. |
| `source_format` | string | Auto-detected tag: `"jsonl"`, `"logfmt"`, `"syslog_rfc5424"`, `"syslog_rfc3164"`, `"cef"`, `"leef"`, `"unparsed"`, or `"raw"` (when `--format raw`). |
| `source_path` | string | Safe POSIX path (`"stdin"` for stdin). |
| `byte_offset` | int | Exact byte offset from byte `0` of the input stream. |
| `raw_timestamp` | string \| null | First valid ISO 8601 / RFC 3339 timestamp found on the line. |
| `normalized_utc_timestamp` | string \| null | Canonical UTC `Z` timestamp when timezone is present; `null` for naive timestamps. |
| `precision` | string | `"millisecond"`, `"microsecond"`, `"second"`, or `"none"`. |

Records are sorted deterministically by `(source_path, byte_offset)`.

### Envelope v0 Mapping

Vendored schema: [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance: `Koality-Assured/koality-findings-normalizer@fb3e585`).

- `rule_id`: `ioc.<type>` (`ioc.ipv4`, `ioc.ipv6`, `ioc.domain`, `ioc.md5`, `ioc.sha1`, `ioc.sha256`, `ioc.url`, `ioc.user_agent`).
- `rule_version`: loaded rule pack `version` (default `"1.0.0"`).
- `pack`: `{ "name": pack.id, "version": pack.version }`.
- `severity`: `"info"` (raw extraction does not assert maliciousness; threat feed matching arrives in Slice 5).
- `confidence`: `"high"` for validated IPs and hex hashes; `"medium"` for syntactic domain, URL, and User-Agent matches.
- `location`: `{ "path": source_path, "start_line": 1-based line, "start_column": 1-based char column }`.
- `evidence_hash`: SHA-256 hex digest of `raw_line` (never the whole file).
- `finding_id`: SHA-256 hex digest of canonical JSON over `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)` — matching `koality-findings-normalizer` v0.
- `timestamps.ingested_at`: `--ingested-at` normalized to UTC `Z`, else deterministic epoch sentinel `1970-01-01T00:00:00Z`.
- `timestamps.scan_time`: omitted unless `normalized_utc_timestamp` is present on the source record.
- Top-level extension fields:
  - `ext_ioc_pack_id`: rule pack `id`
  - `ext_ioc_pack_version`: rule pack `version`
  - `ext_ioc_pack_schema_version`: rule pack schema version (`"1"`)
  - `ext_ioc_pack_engine_compat`: declared SemVer engine compatibility range
  - `ext_ioc_pack_sha256`: lowercase SHA-256 hex digest of the raw pack file bytes
- Per-finding extension fields (`^ext_[a-z0-9]+_[a-z0-9_]+$`):
  - `ext_ioc_type`: `"ipv4" | "ipv6" | "domain" | "md5" | "sha1" | "sha256" | "url" | "user_agent"`
  - `ext_ioc_value`: canonical normalized indicator value (lowercase for IPs/domains/hashes, lowercase scheme+host for URLs, trimmed original case for User-Agents)
  - `ext_ioc_byte_offset`: exact byte offset of the indicator match in the source stream
  - `ext_ioc_line_byte_offset`: byte offset of the start of the source line
  - `ext_ioc_context`: bounded single-line surrounding text span (`context.span_chars` before/after)
  - `ext_ioc_dedup_count`: total occurrences of `(ext_ioc_type, ext_ioc_value)` across the run

## Development & Checks

```bash
ruff format --check
ruff check
pytest tests
```

## Roadmap

| Slice | Scope | Status |
| --- | --- | --- |
| Slice 0 | Canonical `LogRecord` JSONL, IPv4/IPv6/domain/MD5/SHA-1/SHA-256 extractor, Envelope v0 JSON + findings JSONL, `koality-ioc-timeline` CLI, golden tests | **Implemented** |
| Slice 1 | Versioned TOML rule packs, URL and User-Agent extraction, capture context, dedup counts | **Implemented** |
| Slice 2 | Multi-format parsers (JSON-lines, logfmt, RFC 3164/5424 syslog, CEF/LEEF line-mode, auto-detection, `unparsed` passthrough) | **Implemented** |
| Slice 3 | Timeline merge with plaso `l2tcsv`/TLN CSV exports and clock-skew offset reporting | **Implemented** |
| Slice 4 | Pivot CSV output and versioned schemas for all four outputs | Planned |
| Slice 5 | Offline pinned threat-feed snapshot matching | Planned |
| Slice 6 | Cross-container determinism CI gate and published image digest | Planned |
| Slice 7 | Optional STIX 2.1 Cyber-observable Objects export | Planned |

## Security

See [SECURITY.md](SECURITY.md). All committed test fixtures are synthetic (RFC 5737 TEST-NET IPv4, RFC 3849 IPv6, RFC 2606 domains, synthetic hex hashes) and contain no real IPs, domains, credentials, or PII.

## License

MIT — see [LICENSE](LICENSE).
