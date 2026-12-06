"""Deterministic 16-rule performance, reliability, and security analyzer for HAR captures."""

from __future__ import annotations

from collections import Counter, defaultdict
import math
from typing import Any
from urllib.parse import urlparse

from models import (
    CaptureReport,
    CaptureSummary,
    EndpointStats,
    Finding,
    HarEntry,
)
from parser import parse_har_data
from sanitizer import SENSITIVE_QUERY_KEYS, sanitize_har_data

_TEXT_COMPRESSIBLE_TYPES = {"document", "api", "script", "stylesheet"}
_STATIC_CACHEABLE_TYPES = {"script", "stylesheet", "image", "font", "wasm"}
_AUTH_COOKIE_HINTS = ("session", "sess", "auth", "token", "jwt", "sid", "csrf", "xsrf", "login", "id")

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0-100) without third-party dependencies."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def _format_bytes(num: float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(val) < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num:.0f} B"


def _is_localhost(host: str) -> bool:
    clean = host.split(":")[0].lower()
    return clean in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or clean.endswith(".local")


def _mask_url_for_evidence(entry: HarEntry) -> str:
    if not entry.query_params:
        return f"{entry.method} {entry.host}{entry.path}"
    safe_qs: list[str] = []
    for k, v in entry.query_params:
        if k.lower() in SENSITIVE_QUERY_KEYS or any(
            frag in k.lower() for frag in ("secret", "token", "apikey", "api_key", "password", "passwd")
        ):
            safe_qs.append(f"{k}=[REDACTED]")
        else:
            safe_qs.append(f"{k}={v[:24]}")
    return f"{entry.method} {entry.host}{entry.path}?{'&'.join(safe_qs)}"


def _build_endpoint_stats(entries: list[HarEntry]) -> list[EndpointStats]:
    grouped: dict[tuple[str, str, str], list[HarEntry]] = defaultdict(list)
    for entry in entries:
        grouped[(entry.host, entry.method, entry.route_template)].append(entry)

    stats: list[EndpointStats] = []
    for (host, method, template), group in grouped.items():
        durations = [e.timings.total_ms for e in group]
        waits = [e.timings.wait_ms for e in group]
        statuses = Counter(str(e.status) for e in group)
        errors = sum(1 for e in group if e.status == 0 or e.status >= 400)
        total_xfer = sum(e.transfer_size for e in group)
        avg_body = sum(e.response_body_size for e in group) / max(len(group), 1)
        stats.append(
            EndpointStats(
                route_key=f"{method} {template}",
                method=method,
                host=host,
                route_template=template,
                count=len(group),
                error_count=errors,
                status_codes=dict(sorted(statuses.items())),
                p50_ms=percentile(durations, 50),
                p95_ms=percentile(durations, 95),
                p99_ms=percentile(durations, 99),
                max_ms=max(durations) if durations else 0.0,
                avg_wait_ms=sum(waits) / max(len(waits), 1),
                total_transfer_bytes=total_xfer,
                avg_body_bytes=avg_body,
            )
        )

    stats.sort(key=lambda s: (-s.p95_ms, -s.count, s.route_key))
    return stats


def _build_domain_breakdown(entries: list[HarEntry]) -> list[dict[str, Any]]:
    by_host: dict[str, list[HarEntry]] = defaultdict(list)
    for entry in entries:
        by_host[entry.host or "(unknown)"].append(entry)
    total_bytes = sum(e.transfer_size for e in entries) or 1

    rows: list[dict[str, Any]] = []
    for host, group in by_host.items():
        xfer = sum(e.transfer_size for e in group)
        durations = [e.timings.total_ms for e in group]
        errs = sum(1 for e in group if e.status == 0 or e.status >= 400)
        rows.append(
            {
                "host": host,
                "is_third_party": any(e.is_third_party for e in group),
                "requests": len(group),
                "errors": errs,
                "transfer_bytes": xfer,
                "transfer_pct": round((xfer / total_bytes) * 100.0, 1),
                "p95_ms": round(percentile(durations, 95), 1),
            }
        )
    rows.sort(key=lambda r: (-r["transfer_bytes"], -r["requests"], r["host"]))
    return rows


def _build_resource_breakdown(entries: list[HarEntry]) -> list[dict[str, Any]]:
    by_type: dict[str, list[HarEntry]] = defaultdict(list)
    for entry in entries:
        by_type[entry.resource_type].append(entry)
    total_bytes = sum(e.transfer_size for e in entries) or 1

    rows: list[dict[str, Any]] = []
    for rtype, group in by_type.items():
        xfer = sum(e.transfer_size for e in group)
        rows.append(
            {
                "resource_type": rtype,
                "requests": len(group),
                "transfer_bytes": xfer,
                "transfer_pct": round((xfer / total_bytes) * 100.0, 1),
                "avg_ms": round(sum(e.timings.total_ms for e in group) / max(len(group), 1), 1),
            }
        )
    rows.sort(key=lambda r: (-r["transfer_bytes"], -r["requests"]))
    return rows


def _detect_n_plus_one(entries: list[HarEntry]) -> list[tuple[str, list[HarEntry]]]:
    """Detect N+1 API bursts (>= 4 calls to same normalized API route within 2.5s)."""
    by_route: dict[str, list[HarEntry]] = defaultdict(list)
    for e in entries:
        if e.method in ("GET", "POST") and e.resource_type in ("api", "other") and "{" in e.route_template:
            by_route[f"{e.host} {e.route_key}"].append(e)
        elif e.method == "GET" and e.resource_type == "api":
            by_route[f"{e.host} {e.route_key}"].append(e)

    bursts: list[tuple[str, list[HarEntry]]] = []
    for key, group in by_route.items():
        if len(group) < 4:
            continue
        ordered = sorted(group, key=lambda x: x.start_offset_ms)
        # Sliding window of 2500ms
        best_window: list[HarEntry] = []
        left = 0
        for right in range(len(ordered)):
            while ordered[right].start_offset_ms - ordered[left].start_offset_ms > 2500.0:
                left += 1
            window = ordered[left : right + 1]
            if len(window) > len(best_window):
                best_window = window
        if len(best_window) >= 4:
            bursts.append((key, best_window))
    bursts.sort(key=lambda item: -len(item[1]))
    return bursts


def _detect_redirect_chains(entries: list[HarEntry]) -> list[list[HarEntry]]:
    """Detect multi-hop 3xx redirect chains (>= 2 hops)."""
    by_url: dict[str, list[HarEntry]] = defaultdict(list)
    for e in entries:
        by_url[e.url].append(e)

    visited: set[int] = set()
    chains: list[list[HarEntry]] = []
    for e in entries:
        if e.index in visited or not (300 <= e.status < 400 and e.redirect_url):
            continue
        chain = [e]
        visited.add(e.index)
        cur = e
        while cur.redirect_url:
            next_candidates = [
                cand
                for cand in by_url.get(cur.redirect_url, [])
                if cand.index > cur.index and cand.index not in visited
            ]
            if not next_candidates:
                break
            nxt = next_candidates[0]
            chain.append(nxt)
            visited.add(nxt.index)
            if 300 <= nxt.status < 400 and nxt.redirect_url:
                cur = nxt
            else:
                break
        hops = sum(1 for item in chain if 300 <= item.status < 400)
        if hops >= 2:
            chains.append(chain)
    return chains


def _evaluate_findings(
    raw_entries: list[HarEntry],
    primary_host: str,
    p95_ms: float,
    third_party_bytes_pct: float,
) -> list[Finding]:
    findings: list[Finding] = []

    # HS001: Slow Backend TTFB (>= 800ms)
    slow_ttfb = [e for e in raw_entries if e.timings.wait_ms >= 800.0]
    if slow_ttfb:
        worst = sorted(slow_ttfb, key=lambda x: -x.timings.wait_ms)
        sev = "critical" if worst[0].timings.wait_ms >= 1500.0 else "high"
        findings.append(
            Finding(
                rule_id="HS001",
                pillar="performance",
                severity=sev,
                title="Slow Backend TTFB (Time To First Byte)",
                message=(
                    f"{len(slow_ttfb)} request(s) spent >= 800 ms waiting on server response "
                    f"(worst: {worst[0].timings.wait_ms:.0f} ms on {worst[0].route_key})."
                ),
                recommendation=(
                    "Profile database queries, cache hot reads, and move blocking webhook or "
                    "third-party calls onto background workers."
                ),
                affected_entries=[e.index for e in worst],
                evidence=[
                    f"#{e.index} {e.method} {e.host}{e.path} -> wait {e.timings.wait_ms:.0f} ms (total {e.timings.total_ms:.0f} ms)"
                    for e in worst[:6]
                ],
                impact_score=22 if sev == "critical" else 14,
            )
        )

    # HS002: Elevated Capture p95 Latency (>= 1000ms)
    if p95_ms >= 1000.0:
        sev = "high" if p95_ms >= 1500.0 else "medium"
        slowest = sorted(raw_entries, key=lambda x: -x.timings.total_ms)[:5]
        findings.append(
            Finding(
                rule_id="HS002",
                pillar="performance",
                severity=sev,
                title="High Tail Latency (p95 >= 1000 ms)",
                message=f"Overall capture p95 latency reached {p95_ms:.0f} ms, degrading perceived responsiveness.",
                recommendation="Establish a < 500 ms p95 API budget and eliminate serial waterfalls on critical paths.",
                affected_entries=[e.index for e in slowest],
                evidence=[f"#{e.index} {e.route_key} ({e.timings.total_ms:.0f} ms)" for e in slowest],
                impact_score=14 if sev == "high" else 8,
            )
        )

    # HS003: N+1 / Duplicate API Burst
    bursts = _detect_n_plus_one(raw_entries)
    if bursts:
        all_burst_ids: list[int] = []
        evidence: list[str] = []
        for route_sig, group in bursts[:4]:
            span_ms = group[-1].start_offset_ms - group[0].start_offset_ms
            all_burst_ids.extend(e.index for e in group)
            evidence.append(
                f"{route_sig}: {len(group)} calls within {span_ms:.0f} ms (avg {sum(e.timings.total_ms for e in group)/len(group):.0f} ms)"
            )
        sev = "critical" if len(bursts[0][1]) >= 8 else "high"
        findings.append(
            Finding(
                rule_id="HS003",
                pillar="performance",
                severity=sev,
                title="N+1 / Duplicate API Request Burst",
                message=(
                    f"Detected {len(bursts)} API burst pattern(s); worst route triggered "
                    f"{len(bursts[0][1])} calls in a 2.5 s window."
                ),
                recommendation=(
                    "Batch item lookups into a single bulk endpoint (e.g., GET /items?ids=...) "
                    "or deduplicate concurrent client fetches with a request cache."
                ),
                affected_entries=sorted(set(all_burst_ids)),
                evidence=evidence,
                impact_score=20 if sev == "critical" else 13,
            )
        )

    # HS004: Uncompressed Text / JSON / JS / CSS Payloads (>= 10KB)
    uncompressed = [
        e
        for e in raw_entries
        if e.resource_type in _TEXT_COMPRESSIBLE_TYPES
        and e.status == 200
        and e.response_body_size >= 10_240
        and not any(enc in e.content_encoding for enc in ("gzip", "br", "deflate", "zstd"))
    ]
    if uncompressed:
        ordered = sorted(uncompressed, key=lambda x: -x.response_body_size)
        wasted = sum(e.response_body_size for e in ordered)
        sev = "high" if wasted >= 250_000 else "medium"
        findings.append(
            Finding(
                rule_id="HS004",
                pillar="performance",
                severity=sev,
                title="Uncompressed Text / JS / JSON Responses",
                message=(
                    f"{len(ordered)} compressible response(s) totaling {_format_bytes(wasted)} "
                    f"were served without Brotli or Gzip compression."
                ),
                recommendation="Enable Brotli (br) with Gzip fallback at your CDN or reverse proxy for all text/*, application/json, and JS/CSS MIME types.",
                affected_entries=[e.index for e in ordered],
                evidence=[
                    f"#{e.index} {e.host}{e.path} ({_format_bytes(e.response_body_size)}, {e.mime_type or e.resource_type})"
                    for e in ordered[:6]
                ],
                impact_score=14 if sev == "high" else 8,
            )
        )

    # HS005: Oversized Assets or Payloads
    oversized: list[HarEntry] = []
    for e in raw_entries:
        if e.resource_type in ("script", "stylesheet") and e.response_body_size >= 256_000:
            oversized.append(e)
        elif e.resource_type == "image" and e.response_body_size >= 512_000:
            oversized.append(e)
        elif e.resource_type == "api" and e.response_body_size >= 512_000:
            oversized.append(e)
    if oversized:
        ordered = sorted(oversized, key=lambda x: -x.response_body_size)
        findings.append(
            Finding(
                rule_id="HS005",
                pillar="performance",
                severity="high" if ordered[0].response_body_size >= 512_000 else "medium",
                title="Oversized JavaScript, Image, or API Payload",
                message=(
                    f"{len(ordered)} asset(s) exceed recommended payload budgets "
                    f"(largest: {_format_bytes(ordered[0].response_body_size)} on {ordered[0].path})."
                ),
                recommendation="Code-split large JS bundles, convert hero images to AVIF/WebP, and paginate large API collections.",
                affected_entries=[e.index for e in ordered],
                evidence=[
                    f"#{e.index} [{e.resource_type}] {e.host}{e.path} -> {_format_bytes(e.response_body_size)}"
                    for e in ordered[:6]
                ],
                impact_score=12,
            )
        )

    # HS006: Missing Cache Headers on Static Assets
    uncached_static = [
        e
        for e in raw_entries
        if e.resource_type in _STATIC_CACHEABLE_TYPES
        and e.status == 200
        and not e.is_third_party
        and (
            not e.cache_control
            or "no-store" in e.cache_control.lower()
            or "max-age=0" in e.cache_control.lower()
        )
    ]
    if uncached_static:
        findings.append(
            Finding(
                rule_id="HS006",
                pillar="performance",
                severity="medium",
                title="Static Assets Missing Immutable Browser Cache Policy",
                message=f"{len(uncached_static)} first-party static asset(s) lack long-lived Cache-Control headers.",
                recommendation="Serve content-hashed static files with 'Cache-Control: public, max-age=31536000, immutable'.",
                affected_entries=[e.index for e in uncached_static],
                evidence=[
                    f"#{e.index} {e.path} (Cache-Control: {e.cache_control or 'MISSING'})"
                    for e in uncached_static[:6]
                ],
                impact_score=7,
            )
        )

    # HS007: Multi-hop Redirect Chains
    chains = _detect_redirect_chains(raw_entries)
    if chains:
        ids = [e.index for chain in chains for e in chain]
        findings.append(
            Finding(
                rule_id="HS007",
                pillar="performance",
                severity="medium",
                title="Multi-Hop HTTP Redirect Chain",
                message=f"Detected {len(chains)} redirect chain(s) adding unnecessary round-trips before content loads.",
                recommendation="Link directly to canonical HTTPS URLs and collapse multi-hop proxy redirects into a single 301/308 hop.",
                affected_entries=ids,
                evidence=[
                    " -> ".join(f"{e.status} {e.host}{e.path}" for e in chain)
                    for chain in chains[:4]
                ],
                impact_score=6,
            )
        )

    # HS008: Excessive CORS Preflight Overhead
    api_entries = [e for e in raw_entries if e.resource_type in ("api", "preflight")]
    preflights = [e for e in raw_entries if e.method == "OPTIONS"]
    if len(preflights) >= 3 and api_entries and (len(preflights) / len(api_entries)) >= 0.15:
        findings.append(
            Finding(
                rule_id="HS008",
                pillar="performance",
                severity="low",
                title="Excessive CORS Preflight (OPTIONS) Overhead",
                message=(
                    f"{len(preflights)} OPTIONS preflight calls account for "
                    f"{(len(preflights)/len(api_entries))*100:.0f}% of API traffic."
                ),
                recommendation="Set 'Access-Control-Max-Age: 86400' on preflight responses or proxy API calls under the same origin.",
                affected_entries=[e.index for e in preflights],
                evidence=[f"#{e.index} OPTIONS {e.host}{e.path} ({e.timings.total_ms:.0f} ms)" for e in preflights[:5]],
                impact_score=4,
            )
        )

    # HS009: Heavy Third-Party Footprint
    third_party = [e for e in raw_entries if e.is_third_party]
    if third_party and (
        third_party_bytes_pct >= 40.0 or (len(third_party) / max(len(raw_entries), 1)) >= 0.35
    ):
        hosts = Counter(e.host for e in third_party).most_common(5)
        findings.append(
            Finding(
                rule_id="HS009",
                pillar="performance",
                severity="medium",
                title="Heavy Third-Party Script & Asset Footprint",
                message=(
                    f"Third-party hosts account for {len(third_party)}/{len(raw_entries)} requests "
                    f"and {third_party_bytes_pct:.1f}% of transfer bytes."
                ),
                recommendation="Defer non-critical analytics/marketing tags, self-host fonts, and audit vendor bundle weight.",
                affected_entries=[e.index for e in third_party],
                evidence=[f"{h}: {cnt} request(s)" for h, cnt in hosts],
                impact_score=7,
            )
        )

    # HS010: Server 5xx Errors
    err_5xx = [e for e in raw_entries if 500 <= e.status < 600]
    if err_5xx:
        findings.append(
            Finding(
                rule_id="HS010",
                pillar="reliability",
                severity="critical",
                title="HTTP 5xx Server Errors Observed",
                message=f"{len(err_5xx)} request(s) failed with 5xx server error status codes.",
                recommendation="Inspect upstream service logs and add circuit breakers, timeouts, and bounded retries with backoff.",
                affected_entries=[e.index for e in err_5xx],
                evidence=[
                    f"#{e.index} {e.status} {e.method} {e.host}{e.path} ({e.timings.total_ms:.0f} ms)"
                    for e in err_5xx[:6]
                ],
                impact_score=30,
            )
        )

    # HS011: Client 4xx Errors
    err_4xx = [e for e in raw_entries if 400 <= e.status < 500]
    if err_4xx:
        sev = "high" if len(err_4xx) >= 3 else "medium"
        findings.append(
            Finding(
                rule_id="HS011",
                pillar="reliability",
                severity=sev,
                title="HTTP 4xx Client / Contract Errors Observed",
                message=f"{len(err_4xx)} request(s) returned 4xx error responses.",
                recommendation="Verify API route contracts, auth token refresh logic, and missing static asset references.",
                affected_entries=[e.index for e in err_4xx],
                evidence=[
                    f"#{e.index} {e.status} {e.method} {e.host}{e.path}" for e in err_4xx[:6]
                ],
                impact_score=14 if sev == "high" else 8,
            )
        )

    # HS012: Aborted / Zero-Status Failed Requests
    failed = [e for e in raw_entries if e.status == 0]
    if failed:
        findings.append(
            Finding(
                rule_id="HS012",
                pillar="reliability",
                severity="high",
                title="Aborted or Connection-Failed Requests (Status 0)",
                message=f"{len(failed)} request(s) failed before receiving an HTTP status (timeout, DNS failure, CORS block, or client abort).",
                recommendation="Check TLS/DNS availability, CORS headers, and client AbortController cancellation handling.",
                affected_entries=[e.index for e in failed],
                evidence=[f"#{e.index} {e.method} {e.host}{e.path}" for e in failed[:6]],
                impact_score=16,
            )
        )

    # HS013: Sensitive Credentials / Tokens Exposed in URL Query String
    query_leaks: list[tuple[HarEntry, list[str]]] = []
    for e in raw_entries:
        leaked_keys = [
            k
            for k, v in e.query_params
            if v
            and (
                k.lower() in SENSITIVE_QUERY_KEYS
                or any(frag in k.lower() for frag in ("secret", "token", "apikey", "api_key", "password", "passwd"))
            )
        ]
        if leaked_keys:
            query_leaks.append((e, leaked_keys))
    if query_leaks:
        findings.append(
            Finding(
                rule_id="HS013",
                pillar="security",
                severity="critical",
                title="Sensitive Credential or Token Exposed in URL Query String",
                message=(
                    f"{len(query_leaks)} request(s) transmitted sensitive parameter(s) in URL query strings, "
                    f"exposing credentials to browser history, Referer headers, and proxy logs."
                ),
                recommendation="Move tokens and API keys out of query strings into Authorization headers or HttpOnly cookies, and rotate leaked keys.",
                affected_entries=[e.index for e, _ in query_leaks],
                evidence=[
                    f"#{e.index} {_mask_url_for_evidence(e)} (keys: {', '.join(keys)})"
                    for e, keys in query_leaks[:6]
                ],
                impact_score=32,
            )
        )

    # HS014: Insecure HTTP / Mixed Content
    insecure_http = [
        e for e in raw_entries if e.scheme == "http" and e.host and not _is_localhost(e.host)
    ]
    if insecure_http:
        findings.append(
            Finding(
                rule_id="HS014",
                pillar="security",
                severity="high",
                title="Unencrypted HTTP / Mixed Content Requests",
                message=f"{len(insecure_http)} request(s) used cleartext HTTP to non-localhost origins.",
                recommendation="Enforce HTTPS everywhere with HSTS and rewrite legacy http:// asset references.",
                affected_entries=[e.index for e in insecure_http],
                evidence=[f"#{e.index} {e.method} http://{e.host}{e.path}" for e in insecure_http[:6]],
                impact_score=18,
            )
        )

    # HS015: Missing Core Security Headers on First-Party Document / API Responses
    first_party_docs = [
        e
        for e in raw_entries
        if not e.is_third_party
        and e.status == 200
        and e.resource_type in ("document", "api")
        and e.scheme == "https"
    ]
    missing_hdr_evidence: list[str] = []
    missing_hdr_ids: list[int] = []
    for e in first_party_docs:
        missing: list[str] = []
        if "strict-transport-security" not in e.response_headers:
            missing.append("Strict-Transport-Security")
        if "x-content-type-options" not in e.response_headers:
            missing.append("X-Content-Type-Options")
        if e.resource_type == "document" and "content-security-policy" not in e.response_headers:
            missing.append("Content-Security-Policy")
        if missing:
            missing_hdr_ids.append(e.index)
            if len(missing_hdr_evidence) < 6:
                missing_hdr_evidence.append(f"#{e.index} {e.host}{e.path} missing: {', '.join(missing)}")
    if missing_hdr_ids:
        findings.append(
            Finding(
                rule_id="HS015",
                pillar="security",
                severity="medium",
                title="Missing HTTP Security Hardening Headers",
                message=f"{len(missing_hdr_ids)} first-party HTTPS response(s) omit HSTS, CSP, or X-Content-Type-Options.",
                recommendation="Configure Strict-Transport-Security, X-Content-Type-Options: nosniff, and Content-Security-Policy at the edge or app middleware.",
                affected_entries=missing_hdr_ids,
                evidence=missing_hdr_evidence,
                impact_score=10,
            )
        )

    # HS016: Insecure Set-Cookie Attributes on Session / Auth Cookies
    insecure_cookies: list[str] = []
    insecure_cookie_ids: list[int] = []
    for e in raw_entries:
        for raw_sc in e.response_headers.get("set-cookie", []):
            parts = [p.strip() for p in raw_sc.split(";")]
            if not parts or "=" not in parts[0]:
                continue
            cname = parts[0].split("=", 1)[0].strip()
            attrs = {p.lower().split("=")[0].strip() for p in parts[1:] if p}
            missing_flags: list[str] = []
            is_auth = any(h in cname.lower() for h in _AUTH_COOKIE_HINTS)
            if e.scheme == "https" and "secure" not in attrs:
                missing_flags.append("Secure")
            if is_auth and "httponly" not in attrs:
                missing_flags.append("HttpOnly")
            if is_auth and "samesite" not in attrs:
                missing_flags.append("SameSite")
            if missing_flags:
                insecure_cookie_ids.append(e.index)
                if len(insecure_cookies) < 6:
                    insecure_cookies.append(
                        f"#{e.index} {e.host}{e.path} cookie '{cname}' missing {', '.join(missing_flags)}"
                    )
    if insecure_cookie_ids:
        findings.append(
            Finding(
                rule_id="HS016",
                pillar="security",
                severity="high",
                title="Insecure Session / Auth Cookie Attributes",
                message=f"{len(insecure_cookie_ids)} Set-Cookie header(s) lack HttpOnly, Secure, or SameSite protections.",
                recommendation="Set 'HttpOnly; Secure; SameSite=Lax' (or Strict) on all session and authentication cookies.",
                affected_entries=sorted(set(insecure_cookie_ids)),
                evidence=insecure_cookies,
                impact_score=18,
            )
        )

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -f.impact_score, f.rule_id))
    return findings


def analyze_har_data(
    har_data: dict[str, Any],
    *,
    source_file: str = "capture.har",
    primary_host: str | None = None,
) -> CaptureReport:
    """Analyze a HAR 1.2 dictionary and return a sanitized, agent-safe CaptureReport."""
    # Parse raw first ONLY to evaluate security findings (such as query-string token detection),
    # then immediately sanitize the HAR data so every stored entry and output artifact is secret-free.
    creator, inferred_primary, raw_entries = parse_har_data(har_data, primary_host=primary_host)
    sanitized_data, redaction_counts = sanitize_har_data(har_data, strip_response_bodies=False, redact_pii=True)
    _, _, safe_entries = parse_har_data(sanitized_data, primary_host=inferred_primary)

    total_reqs = len(raw_entries)
    total_transfer = sum(e.transfer_size for e in raw_entries)
    total_body = sum(e.response_body_size for e in raw_entries)
    durations = [e.timings.total_ms for e in raw_entries]
    waits = [e.timings.wait_ms for e in raw_entries]

    total_duration_ms = max((e.end_offset_ms for e in raw_entries), default=0.0)
    err_4xx = sum(1 for e in raw_entries if 400 <= e.status < 500)
    err_5xx = sum(1 for e in raw_entries if 500 <= e.status < 600)
    failed = sum(1 for e in raw_entries if e.status == 0)
    error_rate_pct = ((err_4xx + err_5xx + failed) / total_reqs * 100.0) if total_reqs else 0.0

    p50_ms = percentile(durations, 50)
    p90_ms = percentile(durations, 90)
    p95_ms = percentile(durations, 95)
    p99_ms = percentile(durations, 99)
    avg_ttfb = (sum(waits) / total_reqs) if total_reqs else 0.0

    tp_entries = [e for e in raw_entries if e.is_third_party]
    tp_bytes = sum(e.transfer_size for e in tp_entries)
    tp_bytes_pct = (tp_bytes / total_transfer * 100.0) if total_transfer else 0.0

    fp_static = [e for e in raw_entries if e.resource_type in _STATIC_CACHEABLE_TYPES and not e.is_third_party and e.status == 200]
    cached_static = [
        e
        for e in fp_static
        if e.cache_control
        and "no-store" not in e.cache_control.lower()
        and "max-age=0" not in e.cache_control.lower()
    ]
    cached_static_pct = (len(cached_static) / len(fp_static) * 100.0) if fp_static else 100.0

    compressible = [
        e for e in raw_entries if e.resource_type in _TEXT_COMPRESSIBLE_TYPES and e.status == 200 and e.response_body_size >= 10_240
    ]
    compressed = [
        e for e in compressible if any(enc in e.content_encoding for enc in ("gzip", "br", "deflate", "zstd"))
    ]
    compressed_text_pct = (len(compressed) / len(compressible) * 100.0) if compressible else 100.0

    findings = _evaluate_findings(raw_entries, inferred_primary, p95_ms, tp_bytes_pct)

    perf_deduction = sum(f.impact_score for f in findings if f.pillar == "performance")
    rel_deduction = sum(f.impact_score for f in findings if f.pillar == "reliability")
    sec_deduction = sum(f.impact_score for f in findings if f.pillar == "security")

    perf_score = max(0, 100 - perf_deduction)
    rel_score = max(0, 100 - rel_deduction)
    sec_score = max(0, 100 - sec_deduction)
    health_score = int(round(perf_score * 0.45 + rel_score * 0.30 + sec_score * 0.25))

    has_critical = any(f.severity == "critical" for f in findings)
    if health_score < 60 or has_critical:
        verdict = "FAIL"
    elif health_score < 85 or any(f.severity == "high" for f in findings):
        verdict = "WARN"
    else:
        verdict = "PASS"

    summary = CaptureSummary(
        source_file=source_file,
        creator=creator,
        primary_host=inferred_primary,
        total_requests=total_reqs,
        total_duration_ms=total_duration_ms,
        total_transfer_bytes=total_transfer,
        total_body_bytes=total_body,
        error_4xx_count=err_4xx,
        error_5xx_count=err_5xx,
        failed_count=failed,
        error_rate_pct=error_rate_pct,
        p50_ms=p50_ms,
        p90_ms=p90_ms,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
        avg_ttfb_ms=avg_ttfb,
        third_party_requests=len(tp_entries),
        third_party_bytes=tp_bytes,
        third_party_bytes_pct=tp_bytes_pct,
        cached_static_pct=cached_static_pct,
        compressed_text_pct=compressed_text_pct,
        health_score=health_score,
        performance_score=perf_score,
        reliability_score=rel_score,
        security_score=sec_score,
        verdict=verdict,
    )

    return CaptureReport(
        summary=summary,
        findings=findings,
        endpoints=_build_endpoint_stats(safe_entries),
        domains=_build_domain_breakdown(safe_entries),
        resource_breakdown=_build_resource_breakdown(safe_entries),
        entries=safe_entries,
        redaction_counts=redaction_counts,
    )
