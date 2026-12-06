# HARScope Diagnostics & Export Reference

## 1. Scoring Model & Verdicts

HARScope evaluates every capture offline across three weighted pillars:

- **Performance (45% weight)**: Latency percentiles, TTFB, N+1 duplicate bursts, compression, payload budgets, static caching, redirects, CORS preflights, and third-party footprint.
- **Reliability (30% weight)**: HTTP `5xx` server errors, `4xx` client/contract errors, and aborted zero-status connections.
- **Security & Privacy (25% weight)**: Query-string credential leaks, cleartext HTTP / mixed content, missing HSTS/CSP/X-Content-Type-Options headers, and insecure `Set-Cookie` attributes.

Composite health score:

```text
health_score = round(0.45 * performance + 0.30 * reliability + 0.25 * security)
```

Verdict thresholds:

- **PASS**: `health_score >= 85` and zero `critical` or `high` findings.
- **WARN**: `60 <= health_score < 85` or at least one `high` finding (with zero `critical`).
- **FAIL**: `health_score < 60` or any `critical` finding.

---

## 2. Deterministic Rule Catalog (`HS001`--`HS016`)

| Rule | Pillar | Severity | Trigger Condition |
| :--- | :--- | :--- | :--- |
| `HS001` | Performance | High / Critical | Backend TTFB (`wait_ms`) >= 800 ms (Critical >= 1500 ms). |
| `HS002` | Performance | Medium / High | Overall capture `p95` latency >= 1000 ms (High >= 1500 ms). |
| `HS003` | Performance | High / Critical | N+1 / duplicate API burst: >= 4 calls to the same normalized API route within 2.5 s (Critical >= 8). |
| `HS004` | Performance | Medium / High | Uncompressed text/JSON/JS/CSS response >= 10 KB without `br`, `gzip`, `deflate`, or `zstd`. |
| `HS005` | Performance | Medium / High | Oversized asset: JS/CSS >= 256 KB, Image >= 512 KB, or JSON API >= 512 KB. |
| `HS006` | Performance | Medium | First-party static asset (`script`, `stylesheet`, `image`, `font`, `wasm`) missing immutable `Cache-Control`. |
| `HS007` | Performance | Medium | Multi-hop redirect chain (>= 2 consecutive `3xx` redirects). |
| `HS008` | Performance | Low | `OPTIONS` CORS preflight calls >= 3 and >= 15% of API traffic. |
| `HS009` | Performance | Medium | Third-party hosts exceed 40% of transfer bytes or 35% of total requests. |
| `HS010` | Reliability | Critical | Any HTTP `5xx` server error response. |
| `HS011` | Reliability | Medium / High | HTTP `4xx` client error response (High when >= 3 occurrences). |
| `HS012` | Reliability | High | Aborted or connection-failed request (`status == 0`). |
| `HS013` | Security | Critical | Sensitive key (`token`, `api_key`, `secret`, `password`, `jwt`, `auth`, etc.) exposed in URL query string. |
| `HS014` | Security | High | Unencrypted `http://` request to a non-localhost origin. |
| `HS015` | Security | Medium | First-party HTTPS document or API `200` response missing `Strict-Transport-Security`, `X-Content-Type-Options`, or `Content-Security-Policy` (HTML). |
| `HS016` | Security | High | `Set-Cookie` missing `Secure` (on HTTPS) or auth/session cookie missing `HttpOnly` or `SameSite`. |

---

## 3. URL Template Normalization

Dynamic path segments are automatically collapsed so per-route telemetry, release diffs, N+1 detection, and OpenAPI 3.1 exports group traffic cleanly:

- Standard UUIDs -> `{uuid}`
- Multi-digit numeric IDs (`>= 2` digits) -> `{id}`
- Prefixed domain IDs (`usr_...`, `ord_...`, `sku_...`, `pay_...`, `tx_...`) -> `{id}`
- 16--64 character hex hashes -> `{hash}`
- `YYYY-MM-DD` dates -> `{date}`

---

## 4. Redaction & Sanitization Guarantees

`sanitize_har_data()` operates on a deep copy and replaces every sensitive value with a deterministic 8-char SHA-256 tag (e.g. `[REDACTED:JWT:a1b2c3d4]`) so duplicate tokens remain correlatable without revealing raw credentials:

- Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie` values while preserving security flags, `X-API-Key`, `X-CSRF-Token`, etc.)
- Query parameters matching credential patterns
- Embedded URL userinfo (`scheme://user:pass@host`)
- JWT tokens, `Bearer`/`Basic` credentials, PEM private key blocks, sensitive JSON body fields
- Optional PII (`--keep-pii` disables): email addresses and Luhn-valid payment card numbers

---

## 5. Exported Developer Artifacts

- **Interactive HTML Studio (`*.studio.html` / `diff.html`)**: Single self-contained file with zero external CDN assets, live filter/search, stacked timing bars, header/timing drawer, and Light/Dark theme switcher.
- **Standalone SVGs (`*.scorecard.svg`, `*.waterfall.svg`)**: Embeddable vector graphics for PRs, Jira issues, and postmortems.
- **OpenAPI 3.1.0 (`*.openapi.json`)**: Normalized routes, path/query parameters, and merged JSON schemas inferred from observed requests and responses.
- **Redacted `curl` Script (`*.replay.sh`)**: Safe POSIX shell commands for reproducing API calls.
- **Stdlib `unittest` Suite (`test_*_api.py`)**: Zero-dependency offline Python contract regression tests validating status codes, latency budgets, and JSON response keys against recorded captures.
- **SARIF 2.1.0 (`*.sarif.json`)**: Compatible with GitHub Code Scanning and CI security dashboards.
