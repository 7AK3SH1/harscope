---
name: harscope
description: >-
  Offline HAR 1.2 network waterfall debugger, secret sanitizer, release regression differ,
  and API artifact generator (interactive HTML waterfall studio, standalone SVG scorecards,
  OpenAPI 3.1 specs, redacted curl replay scripts, unittest API suites, and SARIF 2.1.0).
  Use whenever a developer provides a .har or .har.gz browser/API capture to diagnose slow
  endpoints, N+1 calls, errors, payload bloat, security leaks, release regressions, or to
  strip secrets before sharing network traces. Pure Python 3.9+ stdlib, zero pip installs.
---

# HARScope -- Offline HAR Network Waterfall Debugger & API Trace Studio

Debug slow web pages and API captures locally without loading multi-megabyte `.har` files into LLM context or exposing live session tokens. Every command runs 100% offline using only the Python 3.9+ standard library.

## Core Safety Rule (Read First)

NEVER read raw `.har` files directly into context or paste raw headers/cookies into summaries. Raw browser captures contain live `Authorization` headers, `Cookie` / `Set-Cookie` tokens, JWTs, API keys, and PII. Always run `scripts/harscope.py` first so secrets are deterministically redacted before any inspection or artifact export.

## When To Use Each Command

| Goal | Command |
| :--- | :--- |
| Diagnose slow APIs, N+1 bursts, errors, payload bloat, and security headers + build interactive HTML waterfall | `python scripts/harscope.py inspect <capture.har> --html report.html --json report.json --md report.md` |
| Strip cookies, JWTs, Bearer tokens, query secrets, and PII before attaching to Jira/GitHub | `python scripts/harscope.py sanitize <capture.har> -o clean.har` |
| Compare two releases (before vs after deploy) with CI exit gating (`0` PASS / `2` FAIL) | `python scripts/harscope.py diff <baseline.har> <candidate.har> --html diff.html --fail-on-regression` |
| Generate OpenAPI 3.1, redacted `curl` script, offline `unittest` suite, SARIF 2.1.0, HTML studio, and SVGs | `python scripts/harscope.py export <capture.har> -o out_dir --formats all` |

## Standard Agent Workflow

1. **Inspect offline first**: Run `inspect` with `--html`, `--md`, and optional `--scorecard-svg` / `--waterfall-svg`. Read only the compact JSON summary printed to stdout (or the redacted Markdown report), never the raw `.har`.
2. **Summarize root causes with evidence**: Cite exact rule IDs (`HS001` through `HS016`), affected entry indices, normalized route templates (`/api/v1/inventory/{id}`), latency percentiles (`p50`, `p95`, `p99`), and the `0-100` composite health score (`PASS`, `WARN`, or `FAIL`).
3. **Verify fixes or compare releases**: When comparing a candidate capture against a baseline, run `diff` with `--html` and `--fail-on-regression`. Report regressed endpoints, call amplification (N+1), error deltas, and new third-party hosts.
4. **Deliver shareable developer artifacts**: Offer `sanitize` for clean `.har` sharing, or `export` to generate OpenAPI 3.1 schemas, redacted `curl` replay scripts, runnable stdlib `unittest` API smoke tests, and SARIF 2.1.0 security reports.

## Key CLI Flags & Exit Codes

- `inspect <har>`:
  - `--primary-host <host>`: Override automatic first-party host detection.
  - `--html <path>`, `--json <path>`, `--md <path>`, `--sarif <path>`
  - `--scorecard-svg <path>`, `--waterfall-svg <path>`
  - `--fail-on-gate` (exit `2` on `FAIL`; add `--strict` to also exit `2` on `WARN`).
- `sanitize <har> -o <out.har>`:
  - `--strip-bodies`: Replace all response bodies with `[STRIPPED_BY_HARSCOPE]`.
  - `--keep-pii`: Preserve emails and card-like patterns while still redacting auth tokens, cookies, and query secrets.
- `diff <baseline.har> <candidate.har>`:
  - `--max-p95-pct <float>` (default `20.0`), `--max-transfer-pct <float>` (default `20.0`), `--min-score-delta <int>` (default `-10`)
  - `--fail-on-regression`: Exit `2` when the release gate verdict is `FAIL`.
- `export <har> -o <dir> --formats all | openapi curl tests sarif md html svg sanitized`
- **Exit codes**: `0` = success/pass, `1` = invalid input/file error, `2` = CI quality or regression gate failed.

## Reference Documentation

See `references/har_diagnostics_guide.md` for the complete 16-rule catalog (`HS001`–`HS016`), scoring formula, redaction guarantees, and exported artifact schemas.
