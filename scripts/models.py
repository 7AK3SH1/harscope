"""Core typed data models for HARScope offline network analysis."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class TimingBreakdown:
    """Per-request timing breakdown in milliseconds (HAR 1.2 normalized)."""

    blocked_ms: float = 0.0
    dns_ms: float = 0.0
    connect_ms: float = 0.0
    ssl_ms: float = 0.0
    send_ms: float = 0.0
    wait_ms: float = 0.0
    receive_ms: float = 0.0
    total_ms: float = 0.0

    def to_dict(self) -> dict[str, float]:
        return {
            "blocked_ms": round(self.blocked_ms, 2),
            "dns_ms": round(self.dns_ms, 2),
            "connect_ms": round(self.connect_ms, 2),
            "ssl_ms": round(self.ssl_ms, 2),
            "send_ms": round(self.send_ms, 2),
            "wait_ms": round(self.wait_ms, 2),
            "receive_ms": round(self.receive_ms, 2),
            "total_ms": round(self.total_ms, 2),
        }


@dataclass
class HarEntry:
    """Normalized representation of a single HAR 1.2 HTTP transaction."""

    index: int
    started_at: str
    start_offset_ms: float
    method: str
    url: str
    scheme: str
    host: str
    path: str
    route_template: str
    query_params: list[tuple[str, str]]
    status: int
    status_text: str
    http_version: str
    mime_type: str
    resource_type: str
    request_headers: dict[str, list[str]]
    response_headers: dict[str, list[str]]
    request_cookies: list[dict[str, Any]]
    response_cookies: list[dict[str, Any]]
    request_body_size: int
    response_body_size: int
    transfer_size: int
    content_encoding: str
    cache_control: str
    redirect_url: str
    timings: TimingBreakdown
    request_post_mime: str = ""
    request_post_text: str = ""
    response_text_sample: str = ""
    is_third_party: bool = False
    server_ip: str = ""
    pageref: str = ""

    @property
    def route_key(self) -> str:
        return f"{self.method} {self.route_template}"

    @property
    def end_offset_ms(self) -> float:
        return self.start_offset_ms + self.timings.total_ms

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "started_at": self.started_at,
            "start_offset_ms": round(self.start_offset_ms, 2),
            "end_offset_ms": round(self.end_offset_ms, 2),
            "method": self.method,
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "path": self.path,
            "route_template": self.route_template,
            "status": self.status,
            "status_text": self.status_text,
            "mime_type": self.mime_type,
            "resource_type": self.resource_type,
            "request_body_size": self.request_body_size,
            "response_body_size": self.response_body_size,
            "transfer_size": self.transfer_size,
            "content_encoding": self.content_encoding,
            "cache_control": self.cache_control,
            "redirect_url": self.redirect_url,
            "is_third_party": self.is_third_party,
            "timings": self.timings.to_dict(),
        }


@dataclass
class Finding:
    """Single deterministic performance, reliability, or security finding."""

    rule_id: str
    pillar: str  # performance | reliability | security
    severity: str  # critical | high | medium | low
    title: str
    message: str
    recommendation: str
    affected_entries: list[int] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    impact_score: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointStats:
    """Aggregated telemetry per normalized HTTP route."""

    route_key: str
    method: str
    host: str
    route_template: str
    count: int
    error_count: int
    status_codes: dict[str, int]
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    avg_wait_ms: float
    total_transfer_bytes: int
    avg_body_bytes: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_key": self.route_key,
            "method": self.method,
            "host": self.host,
            "route_template": self.route_template,
            "count": self.count,
            "error_count": self.error_count,
            "status_codes": self.status_codes,
            "p50_ms": round(self.p50_ms, 2),
            "p95_ms": round(self.p95_ms, 2),
            "p99_ms": round(self.p99_ms, 2),
            "max_ms": round(self.max_ms, 2),
            "avg_wait_ms": round(self.avg_wait_ms, 2),
            "total_transfer_bytes": self.total_transfer_bytes,
            "avg_body_bytes": round(self.avg_body_bytes, 1),
        }


@dataclass
class CaptureSummary:
    """Top-level capture metrics and health score."""

    source_file: str
    creator: str
    primary_host: str
    total_requests: int
    total_duration_ms: float
    total_transfer_bytes: int
    total_body_bytes: int
    error_4xx_count: int
    error_5xx_count: int
    failed_count: int
    error_rate_pct: float
    p50_ms: float
    p90_ms: float
    p95_ms: float
    p99_ms: float
    avg_ttfb_ms: float
    third_party_requests: int
    third_party_bytes: int
    third_party_bytes_pct: float
    cached_static_pct: float
    compressed_text_pct: float
    health_score: int
    performance_score: int
    reliability_score: int
    security_score: int
    verdict: str  # PASS | WARN | FAIL

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        for key in (
            "total_duration_ms",
            "error_rate_pct",
            "p50_ms",
            "p90_ms",
            "p95_ms",
            "p99_ms",
            "avg_ttfb_ms",
            "third_party_bytes_pct",
            "cached_static_pct",
            "compressed_text_pct",
        ):
            data[key] = round(float(data[key]), 2)
        return data


@dataclass
class CaptureReport:
    """Complete analysis report for a single HAR capture."""

    summary: CaptureSummary
    findings: list[Finding]
    endpoints: list[EndpointStats]
    domains: list[dict[str, Any]]
    resource_breakdown: list[dict[str, Any]]
    entries: list[HarEntry]
    redaction_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self, include_entries: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "harscope",
            "version": "1.0.0",
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
            "endpoints": [e.to_dict() for e in self.endpoints],
            "domains": self.domains,
            "resource_breakdown": self.resource_breakdown,
            "redaction_counts": self.redaction_counts,
        }
        if include_entries:
            payload["entries"] = [e.to_summary_dict() for e in self.entries]
        return payload


@dataclass
class RouteDelta:
    """Baseline-vs-candidate delta for a single normalized route."""

    route_key: str
    host: str
    status: str  # regressed | improved | stable | added | removed | broken
    baseline_count: int
    candidate_count: int
    baseline_p95_ms: float
    candidate_p95_ms: float
    p95_delta_ms: float
    p95_delta_pct: float
    baseline_bytes: int
    candidate_bytes: int
    bytes_delta: int
    baseline_errors: int
    candidate_errors: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "route_key": self.route_key,
            "host": self.host,
            "status": self.status,
            "baseline_count": self.baseline_count,
            "candidate_count": self.candidate_count,
            "baseline_p95_ms": round(self.baseline_p95_ms, 2),
            "candidate_p95_ms": round(self.candidate_p95_ms, 2),
            "p95_delta_ms": round(self.p95_delta_ms, 2),
            "p95_delta_pct": round(self.p95_delta_pct, 2),
            "baseline_bytes": self.baseline_bytes,
            "candidate_bytes": self.candidate_bytes,
            "bytes_delta": self.bytes_delta,
            "baseline_errors": self.baseline_errors,
            "candidate_errors": self.candidate_errors,
        }


@dataclass
class DiffReport:
    """Complete release-vs-release comparison report."""

    baseline_file: str
    candidate_file: str
    verdict: str  # PASS | WARN | FAIL
    score_delta: int
    p95_delta_ms: float
    p95_delta_pct: float
    transfer_delta_bytes: int
    transfer_delta_pct: float
    request_count_delta: int
    error_count_delta: int
    baseline_summary: CaptureSummary
    candidate_summary: CaptureSummary
    regressions: list[dict[str, Any]]
    improvements: list[dict[str, Any]]
    route_deltas: list[RouteDelta]
    new_third_party_hosts: list[str]
    removed_third_party_hosts: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "harscope",
            "version": "1.0.0",
            "baseline_file": self.baseline_file,
            "candidate_file": self.candidate_file,
            "verdict": self.verdict,
            "score_delta": self.score_delta,
            "p95_delta_ms": round(self.p95_delta_ms, 2),
            "p95_delta_pct": round(self.p95_delta_pct, 2),
            "transfer_delta_bytes": self.transfer_delta_bytes,
            "transfer_delta_pct": round(self.transfer_delta_pct, 2),
            "request_count_delta": self.request_count_delta,
            "error_count_delta": self.error_count_delta,
            "baseline_summary": self.baseline_summary.to_dict(),
            "candidate_summary": self.candidate_summary.to_dict(),
            "regressions": self.regressions,
            "improvements": self.improvements,
            "route_deltas": [r.to_dict() for r in self.route_deltas],
            "new_third_party_hosts": self.new_third_party_hosts,
            "removed_third_party_hosts": self.removed_third_party_hosts,
        }
