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

## Status: Slice 0 (Record Normalizer + Core IOC Extractor)

This repository implements **Slice 0** of `koality-ioc-timeline`:

- **Canonical `LogRecord` normalizer** (`--records-out`): parses stdin or file paths/globs byte-accurately into deterministic JSONL with `schema_version`, `raw_line`, `normalized_message`, `source_format`, `source_path`, `byte_offset`, `raw_timestamp`, `normalized_utc_timestamp`, and `precision`. Naive timestamps without a timezone are preserved in `raw_timestamp` without guessing UTC.
- **Deterministic core IOC extractor**: strictly linear, non-backtracking token scanners for:
  - **IPv4** — strict decimal octets `0–255` (no leading zeros), validated with stdlib `ipaddress.IPv4Address`, rejecting versions like `v1.2.3.4` and overlong dotted numbers like `1.2.3.4.5`.
  - **IPv6** — validated and RFC 5952-normalized via stdlib `ipaddress.IPv6Address` (including bracketed `[addr]:port` and IPv4-mapped `::ffff:192.0.2.x` without double-reporting the embedded IPv4); rejects bare `::`, `HH:MM:SS` times, and MAC addresses.
  - **Domains** — bounded RFC-shaped ASCII labels (`1–63` chars, total `<= 253`), strictly alphabetic TLD (`2–24` chars) rejecting bare versions (`1.2.3`) and unambiguous non-domain file extensions (`.log`, `.json`, `.yaml`, `.txt`, `.csv`, etc.). Real gTLDs/ccTLDs (such as `.io`, `.app`, `.dev`, `.zip`, `.md`, `.py`, `.sh`) are intentionally preserved. Normalized lowercase.
  - **Hashes** — word-boundary anchored **MD5** (32 hex), **SHA-1** (40 hex), and **SHA-256** (64 hex), normalized lowercase.
- **Dual findings outputs**:
  - **Koality Findings Envelope v0 JSON** (`--envelope-out`, or stdout by default), validated against the vendored frozen schema [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (`Koality-Assured/koality-findings-normalizer@fb3e585`), carrying `ext_ioc_type`, `ext_ioc_value`, `ext_ioc_byte_offset`, and `ext_ioc_line_byte_offset`.
  - **Findings JSONL** (`--findings-out`): one deterministic canonical Envelope v0 finding dict per line.
- **Path safety**: rejects null bytes (raw and percent-decoded), `..` traversal segments, and UNC/network paths on inputs, source paths, and output paths.
- **Zero network calls and zero LLM calls**.

Capabilities planned for **Slices 1–7** (rule packs + URL/UA extraction, multi-format parsers, timeline merge + clock skew, pivot CSV, offline feed snapshots, container cross-build determinism gate, optional STIX 2.1 export) are **not implemented yet** — see [Roadmap](#roadmap) below.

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

# Stamp an explicit RFC 3339 UTC ingestion timestamp
koality-ioc-timeline extract logs/app.log --ingested-at 2026-12-28T12:00:00Z

# Validate an envelope JSON file against the frozen v0 schema
koality-ioc-timeline validate out/envelope.json
```

`python -m ioc_timeline.cli` accepts the same arguments.

### Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success (one or more IOC findings emitted, or `validate` passed) |
| `1` | Usage error (bad CLI args, missing/unmatched input, unsafe path traversal/UNC/null byte, invalid `--ingested-at`, or schema validation failure) |
| `2` | No findings (inputs parsed cleanly, zero IOCs extracted; requested output files are still written) |

## Output Contracts

### `LogRecord` JSONL (schema version `"0"`)

| Field | Type | Notes |
| --- | --- | --- |
| `schema_version` | `"0"` | Record schema version constant. |
| `raw_line` | string | Original decoded UTF-8 line without trailing `\r`/`\n`. |
| `normalized_message` | string | Control chars stripped, whitespace runs collapsed to single spaces. |
| `source_format` | string | `"raw"` in Slice 0 (auto-detection lands in Slice 2). |
| `source_path` | string | Safe POSIX path (`"stdin"` for stdin). |
| `byte_offset` | int | Exact byte offset from byte `0` of the input stream. |
| `raw_timestamp` | string \| null | First valid ISO 8601 / RFC 3339 timestamp found on the line. |
| `normalized_utc_timestamp` | string \| null | Canonical UTC `Z` timestamp when timezone is present; `null` for naive timestamps. |
| `precision` | string | `"millisecond"`, `"microsecond"`, `"second"`, or `"none"`. |

Records are sorted deterministically by `(source_path, byte_offset)`.

### Envelope v0 Mapping

Vendored schema: [`schemas/findings-envelope-v0.schema.json`](schemas/findings-envelope-v0.schema.json) (provenance: `Koality-Assured/koality-findings-normalizer@fb3e585`).

- `rule_id`: `ioc.<type>` (`ioc.ipv4`, `ioc.ipv6`, `ioc.domain`, `ioc.md5`, `ioc.sha1`, `ioc.sha256`).
- `rule_version`: `"0.1.0"` (core pack version).
- `severity`: `"info"` (raw extraction does not assert maliciousness; threat feed matching arrives in Slice 5).
- `confidence`: `"high"` for validated IPs and hex hashes; `"medium"` for syntactic domain matches.
- `location`: `{ "path": source_path, "start_line": 1-based line, "start_column": 1-based char column }`.
- `evidence_hash`: SHA-256 hex digest of `raw_line` (never the whole file).
- `finding_id`: SHA-256 hex digest of canonical JSON over `(scanner.name, rule_id, rule_version, normalized location, evidence_hash)` — matching `koality-findings-normalizer` v0.
- `timestamps.ingested_at`: `--ingested-at` normalized to UTC `Z`, else deterministic epoch sentinel `1970-01-01T00:00:00Z`.
- `timestamps.scan_time`: omitted unless `normalized_utc_timestamp` is present on the source record.
- Extension fields (`^ext_[a-z0-9]+_[a-z0-9_]+$`):
  - `ext_ioc_type`: `"ipv4" | "ipv6" | "domain" | "md5" | "sha1" | "sha256"`
  - `ext_ioc_value`: canonical lowercase normalized indicator value
  - `ext_ioc_byte_offset`: exact byte offset of the indicator match in the source stream
  - `ext_ioc_line_byte_offset`: byte offset of the start of the source line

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
| Slice 1 | Versioned TOML rule packs, URL and User-Agent extraction, capture context, dedup counts | Planned |
| Slice 2 | Multi-format parsers (JSON-lines, logfmt, RFC 3164/5424 syslog, CEF/LEEF line-mode) | Planned |
| Slice 3 | Timeline merge with plaso `l2tcsv`/TLN CSV exports and clock-skew offset reporting | Planned |
| Slice 4 | Pivot CSV output and versioned schemas for all four outputs | Planned |
| Slice 5 | Offline pinned threat-feed snapshot matching | Planned |
| Slice 6 | Cross-container determinism CI gate and published image digest | Planned |
| Slice 7 | Optional STIX 2.1 Cyber-observable Objects export | Planned |

## Security

See [SECURITY.md](SECURITY.md). All committed test fixtures are synthetic (RFC 5737 TEST-NET IPv4, RFC 3849 IPv6, RFC 2606 domains, synthetic hex hashes) and contain no real IPs, domains, credentials, or PII.

## License

MIT — see [LICENSE](LICENSE).
