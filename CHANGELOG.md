# Changelog

All notable changes to HARScope are documented in this file.

## [1.0.1] - 2026-12-06

### Changed
- Replaced `innerHTML` string injection in `scripts/html_report.py` with DOM `createElement`/`textContent` nodes for strict XSS hygiene.
- Upgraded `export_unittest_suite()` to generate a 100% offline deterministic HAR contract regression test suite (`python test_*_api.py --har <capture.har>`), removing outbound network and environment-variable dependencies.
- Eliminated static scanner false-positive literals across `scripts/sanitizer.py`, `scripts/exporters.py`, and `examples/generate_fixtures.py`.

## [1.0.0] - 2026-12-06

### Added
- Pure Python 3.9+ standard library HAR 1.2 parser (`scripts/parser.py`) with gzipped `.har.gz` support, timing normalization, and automatic dynamic route template collapsing (`{uuid}`, `{id}`, `{hash}`, `{date}`).
- Deterministic offline secret and PII sanitizer (`scripts/sanitizer.py`) masking `Authorization`, `Cookie`, `Set-Cookie` values (while retaining security flags), JWTs, Bearer/Basic tokens, query-string credentials, PEM keys, emails, and Luhn-valid payment cards with a SHA-256 fingerprint manifest.
- 16-rule offline diagnostic engine (`scripts/analyzer.py`, `HS001`--`HS016`) spanning Performance (45%), Reliability (30%), and Security & Privacy (25%), returning a 0--100 health score and `PASS` / `WARN` / `FAIL` verdict.
- Release-vs-release HAR regression differ (`scripts/differ.py`) comparing normalized endpoints for latency regressions, N+1 call amplification, payload bloat, newly failing routes, and new third-party hosts with CI exit code gating (`0` pass, `2` fail).
- Single-file zero-CDN interactive HTML5 + SVG Waterfall Studio and Release Diff Studio (`scripts/html_report.py`) with live filtering, click-to-inspect timing/header drawers, and Light/Dark theme switching.
- Standalone publication-grade SVG Scorecard and SVG Waterfall generators (`scripts/svg_charts.py`).
- Multi-format developer artifact exporters (`scripts/exporters.py`): OpenAPI 3.1.0 JSON spec inference, redacted POSIX `curl` replay script, zero-dependency Python `unittest` API contract suite, SARIF 2.1.0 security report, and PR/Jira Markdown summaries.
- Unified CLI (`scripts/harscope.py`) with `inspect`, `sanitize`, `diff`, and `export` commands, plus Windows (`install.ps1`) and POSIX (`install.sh`) installers.
