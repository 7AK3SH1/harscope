"""Release-vs-release HAR regression differ with CI threshold gating."""

from __future__ import annotations

from typing import Any

from models import CaptureReport, DiffReport, EndpointStats, RouteDelta


def _pct_delta(base: float, cand: float) -> float:
    if base <= 0.0:
        return 100.0 if cand > 0.0 else 0.0
    return ((cand - base) / base) * 100.0


def diff_reports(
    baseline: CaptureReport,
    candidate: CaptureReport,
    *,
    max_p95_regression_pct: float = 20.0,
    max_transfer_regression_pct: float = 20.0,
    min_score_delta: int = -10,
) -> DiffReport:
    """Compare two CaptureReports on normalized routes and produce a CI regression verdict."""
    base_map: dict[tuple[str, str], EndpointStats] = {
        (ep.host, ep.route_key): ep for ep in baseline.endpoints
    }
    cand_map: dict[tuple[str, str], EndpointStats] = {
        (ep.host, ep.route_key): ep for ep in candidate.endpoints
    }

    all_keys = sorted(set(base_map.keys()) | set(cand_map.keys()))
    route_deltas: list[RouteDelta] = []
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []

    for host, rkey in all_keys:
        b = base_map.get((host, rkey))
        c = cand_map.get((host, rkey))

        if b is None and c is not None:
            status = "broken" if c.error_count > 0 else "added"
            delta = RouteDelta(
                route_key=rkey,
                host=host,
                status=status,
                baseline_count=0,
                candidate_count=c.count,
                baseline_p95_ms=0.0,
                candidate_p95_ms=c.p95_ms,
                p95_delta_ms=c.p95_ms,
                p95_delta_pct=100.0,
                baseline_bytes=0,
                candidate_bytes=c.total_transfer_bytes,
                bytes_delta=c.total_transfer_bytes,
                baseline_errors=0,
                candidate_errors=c.error_count,
            )
            route_deltas.append(delta)
            if c.error_count > 0:
                regressions.append(
                    {
                        "type": "new_failing_route",
                        "severity": "critical",
                        "route": f"{host} {rkey}",
                        "detail": f"New route returned {c.error_count} error(s) across {c.count} request(s).",
                    }
                )
            continue

        if c is None and b is not None:
            route_deltas.append(
                RouteDelta(
                    route_key=rkey,
                    host=host,
                    status="removed",
                    baseline_count=b.count,
                    candidate_count=0,
                    baseline_p95_ms=b.p95_ms,
                    candidate_p95_ms=0.0,
                    p95_delta_ms=-b.p95_ms,
                    p95_delta_pct=-100.0,
                    baseline_bytes=b.total_transfer_bytes,
                    candidate_bytes=0,
                    bytes_delta=-b.total_transfer_bytes,
                    baseline_errors=b.error_count,
                    candidate_errors=0,
                )
            )
            continue

        assert b is not None and c is not None
        p95_d = c.p95_ms - b.p95_ms
        p95_pct = _pct_delta(b.p95_ms, c.p95_ms)
        bytes_d = c.total_transfer_bytes - b.total_transfer_bytes
        bytes_pct = _pct_delta(float(b.total_transfer_bytes), float(c.total_transfer_bytes))

        if c.error_count > b.error_count:
            status = "broken"
            regressions.append(
                {
                    "type": "error_regression",
                    "severity": "critical",
                    "route": f"{host} {rkey}",
                    "detail": f"Errors increased from {b.error_count} to {c.error_count}.",
                }
            )
        elif p95_d >= 75.0 and p95_pct >= max_p95_regression_pct:
            status = "regressed"
            regressions.append(
                {
                    "type": "latency_regression",
                    "severity": "high" if p95_d >= 250.0 else "medium",
                    "route": f"{host} {rkey}",
                    "detail": f"p95 latency rose from {b.p95_ms:.0f} ms to {c.p95_ms:.0f} ms (+{p95_d:.0f} ms / +{p95_pct:.0f}%).",
                }
            )
        elif c.count >= b.count + 4 and c.count >= b.count * 2:
            status = "regressed"
            regressions.append(
                {
                    "type": "request_amplification",
                    "severity": "high",
                    "route": f"{host} {rkey}",
                    "detail": f"Call volume surged from {b.count} to {c.count} requests (possible N+1 regression).",
                }
            )
        elif bytes_d >= 50_000 and bytes_pct >= max_transfer_regression_pct:
            status = "regressed"
            regressions.append(
                {
                    "type": "payload_bloat",
                    "severity": "medium",
                    "route": f"{host} {rkey}",
                    "detail": f"Transferred bytes grew by +{bytes_d // 1024} KB (+{bytes_pct:.0f}%).",
                }
            )
        elif p95_d <= -50.0 and p95_pct <= -15.0:
            status = "improved"
            improvements.append(
                {
                    "type": "latency_improvement",
                    "route": f"{host} {rkey}",
                    "detail": f"p95 latency improved from {b.p95_ms:.0f} ms to {c.p95_ms:.0f} ms ({p95_pct:.0f}%).",
                }
            )
        else:
            status = "stable"

        route_deltas.append(
            RouteDelta(
                route_key=rkey,
                host=host,
                status=status,
                baseline_count=b.count,
                candidate_count=c.count,
                baseline_p95_ms=b.p95_ms,
                candidate_p95_ms=c.p95_ms,
                p95_delta_ms=p95_d,
                p95_delta_pct=p95_pct,
                baseline_bytes=b.total_transfer_bytes,
                candidate_bytes=c.total_transfer_bytes,
                bytes_delta=bytes_d,
                baseline_errors=b.error_count,
                candidate_errors=c.error_count,
            )
        )

    status_rank = {"broken": 0, "regressed": 1, "added": 2, "improved": 3, "stable": 4, "removed": 5}
    route_deltas.sort(key=lambda r: (status_rank.get(r.status, 9), -abs(r.p95_delta_ms), r.route_key))

    bs = baseline.summary
    cs = candidate.summary
    score_delta = cs.health_score - bs.health_score
    p95_delta_ms = cs.p95_ms - bs.p95_ms
    p95_delta_pct = _pct_delta(bs.p95_ms, cs.p95_ms)
    xfer_delta = cs.total_transfer_bytes - bs.total_transfer_bytes
    xfer_delta_pct = _pct_delta(float(bs.total_transfer_bytes), float(cs.total_transfer_bytes))
    req_delta = cs.total_requests - bs.total_requests
    base_errs = bs.error_4xx_count + bs.error_5xx_count + bs.failed_count
    cand_errs = cs.error_4xx_count + cs.error_5xx_count + cs.failed_count
    err_delta = cand_errs - base_errs

    base_tp = {d["host"] for d in baseline.domains if d["is_third_party"]}
    cand_tp = {d["host"] for d in candidate.domains if d["is_third_party"]}
    new_tp = sorted(cand_tp - base_tp)
    removed_tp = sorted(base_tp - cand_tp)

    has_critical_reg = any(r["severity"] == "critical" for r in regressions)
    if (
        has_critical_reg
        or err_delta > 0
        or score_delta <= min_score_delta
        or p95_delta_pct > max_p95_regression_pct
        or xfer_delta_pct > max_transfer_regression_pct
    ):
        verdict = "FAIL"
    elif regressions or new_tp or score_delta < 0:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return DiffReport(
        baseline_file=bs.source_file,
        candidate_file=cs.source_file,
        verdict=verdict,
        score_delta=score_delta,
        p95_delta_ms=p95_delta_ms,
        p95_delta_pct=p95_delta_pct,
        transfer_delta_bytes=xfer_delta,
        transfer_delta_pct=xfer_delta_pct,
        request_count_delta=req_delta,
        error_count_delta=err_delta,
        baseline_summary=bs,
        candidate_summary=cs,
        regressions=regressions,
        improvements=improvements,
        route_deltas=route_deltas,
        new_third_party_hosts=new_tp,
        removed_third_party_hosts=removed_tp,
    )
