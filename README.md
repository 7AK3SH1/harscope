# HARScope -- Offline HAR Network Waterfall Debugger & API Trace Studio

![HARScope Hero Showcase](docs/showcase/hero_banner.png)

**HARScope** is a zero-dependency Python 3.9+ developer toolkit and AI coding-agent skill that turns raw `.har` (HTTP Archive 1.2) and `.har.gz` browser or API captures into:

1. **Secret-Free Sanitized HAR Files**: Strips `Authorization`, `Cookie`, `Set-Cookie` values (preserving security flags), JWTs, Bearer/Basic tokens, query-string secrets, PEM blocks, emails, and Luhn-valid payment cards deterministically before sharing or passing captures to AI agents.
2. **Interactive Offline HTML5 + SVG Waterfall Studio**: Zero-CDN single-file DevTools-grade studio with stacked timing bars (`DNS`, `TCP`, `TLS`, `TTFB/Wait`, `Download`), live filtering, click-to-inspect header/timing drawers, normalized endpoint tables, domain payload charts, and Light/Dark theme switcher.
3. **16-Rule Automated Root-Cause Diagnostics (`HS001`--`HS016`)**: Scores Performance (45%), Reliability (30%), and Security (25%) out of 100 and surfaces slow TTFB, N+1 API bursts, missing compression, oversized bundles, uncached static assets, redirect chains, CORS preflight storms, `4xx`/`5xx`/aborted requests, query credential leaks, mixed content, missing HSTS/CSP, and insecure cookies.
4. **Release-vs-Release Regression Diff & CI Gate**: Collapses dynamic URL IDs (`/api/v1/inventory/1004` -> `/api/v1/inventory/{id}`) to catch p95 latency spikes, N+1 amplification, payload bloat, newly failing routes, and newly added third-party trackers with exit code `2` gating.
5. **Developer Artifact Exporters**: Automatically generates an inferred **OpenAPI 3.1.0** JSON specification, redacted POSIX **`curl`** replay scripts, executable zero-dependency Python **`unittest`** API smoke tests, **SARIF 2.1.0** security findings, PR-ready **Markdown**, and standalone **SVG Scorecards & Waterfalls**.

---

## Visual Showcase

| Interactive Waterfall Studio | Diagnostics & Secret Audit |
| :---: | :---: |
| ![Interactive Waterfall Studio](docs/showcase/01_waterfall_studio.png) | ![Diagnostics & Security Findings](docs/showcase/02_diagnostics_security.png) |

| Release Regression Diff Studio | Normalized Endpoints & Domain Weight |
| :---: | :---: |
| ![Release Regression Diff Studio](docs/showcase/03_release_diff_studio.png) | ![Normalized Endpoints and OpenAPI Export](docs/showcase/04_sanitized_openapi_export.png) |

| Standalone Embeddable SVG Scorecard & Waterfall |
| :---: |
| ![SVG Scorecard and Waterfall](docs/showcase/05_svg_scorecard_cli.png) |

---

## Why Developers & AI Agents Use HARScope

- **No Context Explosion or Token Leaks**: Raw Chrome DevTools `.har` exports routinely exceed 10 MB and embed live session cookies. HARScope runs offline in milliseconds and emits a compact, redacted diagnostic summary.
- **Zero External Dependencies**: Pure Python 3.9+ standard library (`pip install` not required). Works identically on Windows, macOS, Linux, Docker containers, and air-gapped CI runners.
- **Actionable CI & PR Outputs**: Drop `scorecard.svg` or `waterfall.svg` straight into pull requests, upload `*.sarif.json` to GitHub Code Scanning, or fail builds when a deploy introduces an N+1 query storm or p95 regression.

---

## Quick Start

### 1. Inspect a Capture & Build the Interactive HTML Studio

```bash
python scripts/harscope.py inspect examples/checkout_regression_v2.har \
  --html out/studio.html \
  --json out/report.json \
  --md out/report.md \
  --sarif out/report.sarif.json \
  --scorecard-svg out/scorecard.svg \
  --waterfall-svg out/waterfall.svg
```

### 2. Sanitize a Capture Before Sharing in Jira or GitHub

```bash
python scripts/harscope.py sanitize examples/checkout_regression_v2.har \
  -o out/checkout_clean.har
```

Add `--strip-bodies` to remove response payloads completely, or `--keep-pii` to redact only auth tokens and cookies.

### 3. Diff Two Releases with a CI Regression Gate

```bash
python scripts/harscope.py diff \
  examples/checkout_baseline_v1.har \
  examples/checkout_regression_v2.har \
  --html out/release_diff.html \
  --md out/release_diff.md \
  --fail-on-regression
```

Exit codes: `0` = PASS/WARN, `1` = input error, `2` = CI gate failed.

### 4. Export OpenAPI 3.1, Redacted `curl`, and `unittest` Contract Suite

```bash
python scripts/harscope.py export examples/checkout_baseline_v1.har \
  -o out/artifacts \
  --formats all
```

---

## Install as an AI Coding Agent Skill

### Windows (PowerShell)

```powershell
.\install.ps1 -Target antigravity   # or: claude, codex, cursor
```

### macOS / Linux

```bash
./install.sh antigravity            # or: claude, codex, cursor
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Repository Layout

```text
harscope/
├── SKILL.md                         # AI agent skill instructions
├── scripts/
│   ├── harscope.py                  # Unified CLI (inspect, sanitize, diff, export)
│   ├── parser.py                    # Hardened HAR 1.2 + .har.gz parser & route normalizer
│   ├── sanitizer.py                 # Offline secret & PII redactor with SHA-256 manifest
│   ├── analyzer.py                  # 16-rule diagnostic engine (HS001-HS016) & scoring
│   ├── differ.py                    # Release-vs-release endpoint regression differ
│   ├── exporters.py                 # OpenAPI 3.1, curl, unittest, SARIF 2.1, Markdown
│   ├── html_report.py               # Self-contained HTML5 + SVG Waterfall & Diff Studios
│   ├── svg_charts.py                # Standalone SVG scorecard & waterfall renderers
│   └── models.py                    # Typed dataclasses
├── references/
│   └── har_diagnostics_guide.md     # Complete rule catalog and scoring model
├── examples/
│   ├── generate_fixtures.py         # Synthetic fixture generator
│   ├── checkout_baseline_v1.har     # Healthy baseline capture (PASS)
│   └── checkout_regression_v2.har   # Regressed post-deploy capture (FAIL)
└── tests/
    └── test_harscope.py             # Comprehensive unittest suite
```

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
