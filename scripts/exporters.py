"""Developer artifact exporters: OpenAPI 3.1, curl, unittest suite, SARIF 2.1, Markdown."""

from __future__ import annotations

from collections import defaultdict
import json
import re
import shlex
from typing import Any
from urllib.parse import urlparse

from models import CaptureReport, DiffReport, HarEntry

_SKIP_CURL_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    ":authority",
    ":method",
    ":path",
    ":scheme",
}


def _infer_json_schema(value: Any, depth: int = 0) -> dict[str, Any]:
    """Infer a concise JSON Schema fragment from an observed JSON value."""
    if depth >= 4:
        return {}
    if value is None:
        return {"type": ["string", "null"]}
    if isinstance(value, bool):
        return {"type": "boolean"}
    if isinstance(value, int):
        return {"type": "integer"}
    if isinstance(value, float):
        return {"type": "number"}
    if isinstance(value, str):
        return {"type": "string"}
    if isinstance(value, list):
        if not value:
            return {"type": "array", "items": {}}
        return {"type": "array", "items": _infer_json_schema(value[0], depth + 1)}
    if isinstance(value, dict):
        props: dict[str, Any] = {}
        req: list[str] = []
        for k, v in list(value.items())[:25]:
            props[str(k)] = _infer_json_schema(v, depth + 1)
            if v is not None:
                req.append(str(k))
        schema: dict[str, Any] = {"type": "object", "properties": props}
        if req:
            schema["required"] = sorted(req)
        return schema
    return {}


def _merge_schemas(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    if not a:
        return b
    if not b:
        return a
    if a.get("type") == "object" and b.get("type") == "object":
        props = dict(a.get("properties", {}))
        for k, v in b.get("properties", {}).items():
            props[k] = _merge_schemas(props.get(k, {}), v)
        req_a = set(a.get("required", []))
        req_b = set(b.get("required", []))
        merged: dict[str, Any] = {"type": "object", "properties": props}
        common = sorted(req_a & req_b)
        if common:
            merged["required"] = common
        return merged
    return a


def export_openapi(report: CaptureReport, *, include_third_party: bool = False) -> dict[str, Any]:
    """Infer an OpenAPI 3.1.0 specification from observed API traffic in a CaptureReport."""
    api_entries = [
        e
        for e in report.entries
        if e.resource_type == "api"
        and e.method != "OPTIONS"
        and (include_third_party or not e.is_third_party)
    ]

    servers: list[dict[str, str]] = []
    seen_servers: set[str] = set()
    for e in api_entries:
        origin = f"{e.scheme}://{e.host}"
        if origin not in seen_servers and e.host:
            seen_servers.add(origin)
            servers.append({"url": origin})

    paths: dict[str, dict[str, Any]] = {}
    grouped: dict[tuple[str, str], list[HarEntry]] = defaultdict(list)
    for e in api_entries:
        grouped[(e.route_template, e.method.lower())].append(e)

    for (path_tpl, method_l), group in sorted(grouped.items()):
        path_params = re.findall(r"\{([A-Za-z0-9_]+)\}", path_tpl)
        parameters: list[dict[str, Any]] = []
        for pname in path_params:
            parameters.append(
                {
                    "name": pname,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            )

        query_names: set[str] = set()
        for e in group:
            for qk, _ in e.query_params:
                if qk and qk not in query_names:
                    query_names.add(qk)
                    parameters.append(
                        {
                            "name": qk,
                            "in": "query",
                            "required": False,
                            "schema": {"type": "string"},
                        }
                    )

        req_schema: dict[str, Any] = {}
        for e in group:
            if e.request_post_text and "json" in (e.request_post_mime or "json").lower():
                try:
                    parsed_body = json.loads(e.request_post_text)
                    req_schema = _merge_schemas(req_schema, _infer_json_schema(parsed_body))
                except json.JSONDecodeError:
                    pass

        responses: dict[str, Any] = {}
        by_status: dict[str, list[HarEntry]] = defaultdict(list)
        for e in group:
            by_status[str(e.status or 200)].append(e)

        for st_code, st_group in sorted(by_status.items()):
            resp_schema: dict[str, Any] = {}
            for e in st_group:
                if e.response_text_sample and "json" in (e.mime_type or "json").lower():
                    try:
                        parsed_resp = json.loads(e.response_text_sample)
                        resp_schema = _merge_schemas(resp_schema, _infer_json_schema(parsed_resp))
                    except json.JSONDecodeError:
                        pass
            resp_obj: dict[str, Any] = {
                "description": st_group[0].status_text or f"Observed HTTP {st_code} response",
            }
            if resp_schema:
                resp_obj["content"] = {"application/json": {"schema": resp_schema}}
            responses[st_code] = resp_obj

        op_id = re.sub(r"[^A-Za-z0-9]+", "_", f"{method_l}_{path_tpl}").strip("_")
        operation: dict[str, Any] = {
            "operationId": op_id or f"{method_l}_root",
            "summary": f"{method_l.upper()} {path_tpl}",
            "x-observed-count": len(group),
            "responses": responses or {"200": {"description": "OK"}},
        }
        if parameters:
            operation["parameters"] = parameters
        if req_schema and method_l in ("post", "put", "patch"):
            operation["requestBody"] = {
                "required": True,
                "content": {"application/json": {"schema": req_schema}},
            }
        paths.setdefault(path_tpl, {})[method_l] = operation

    return {
        "openapi": "3.1.0",
        "info": {
            "title": f"Inferred API Specification ({report.summary.primary_host or 'capture'})",
            "version": "1.0.0",
            "description": (
                f"Automatically inferred from {len(api_entries)} sanitized HTTP transactions in "
                f"{report.summary.source_file} by HARScope."
            ),
        },
        "servers": servers or [{"url": "https://api.example.com"}],
        "paths": paths,
    }


def export_curl_script(report: CaptureReport, *, api_only: bool = True) -> str:
    """Export a redacted, replayable POSIX shell script of curl commands."""
    lines = [
        "#!/usr/bin/env sh",
        "# Generated by HARScope (redacted replay script -- replace [REDACTED:*] placeholders before running)",
        "set -eu",
        "",
    ]
    selected = [
        e
        for e in report.entries
        if e.method != "OPTIONS" and (not api_only or e.resource_type == "api")
    ]
    if not selected:
        selected = report.entries[:20]

    for e in selected:
        lines.append(f"# Request #{e.index}: expected HTTP {e.status} ({e.timings.total_ms:.0f} ms)")
        cmd = ["curl", "-sS", "-i", "-X", e.method]
        for hname, hvals in sorted(e.request_headers.items()):
            if hname in _SKIP_CURL_HEADERS:
                continue
            for val in hvals:
                cmd.extend(["-H", f"{hname}: {val}"])
        if e.request_post_text and e.method in ("POST", "PUT", "PATCH"):
            cmd.extend(["--data-raw", e.request_post_text])
        cmd.append(e.url)
        lines.append(" ".join(shlex.quote(part) for part in cmd))
        lines.append("")

    return "\n".join(lines)


def export_unittest_suite(report: CaptureReport) -> str:
    """Export a zero-dependency Python stdlib unittest API contract regression test suite."""
    api_entries = [
        e
        for e in report.entries
        if e.resource_type == "api"
        and e.method != "OPTIONS"
        and not e.is_third_party
        and 200 <= e.status < 400
    ]

    # Deduplicate by normalized route while preserving a representative path and observed keys
    seen: set[str] = set()
    cases: list[dict[str, Any]] = []
    for e in api_entries:
        if e.route_key in seen:
            continue
        seen.add(e.route_key)
        expected_keys: list[str] = []
        if e.response_text_sample and "json" in e.mime_type:
            try:
                parsed = json.loads(e.response_text_sample)
                if isinstance(parsed, dict):
                    expected_keys = sorted(str(k) for k in parsed.keys())[:10]
            except json.JSONDecodeError:
                pass
        cases.append(
            {
                "name": re.sub(r"[^a-z0-9]+", "_", f"{e.method.lower()}_{e.route_template.lower()}").strip("_"),
                "method": e.method,
                "path": e.path,
                "expected_status": e.status,
                "budget_ms": max(500, int(e.timings.total_ms * 1.5)),
                "expected_keys": expected_keys,
                "post_body": e.request_post_text if e.method in ("POST", "PUT", "PATCH") else "",
            }
        )

    default_origin = f"https://{report.summary.primary_host}" if report.summary.primary_host else "http://localhost:8000"
    lines = [
        '"""Auto-generated zero-dependency API contract smoke tests (HARScope)."""',
        "",
        "import json",
        "import os",
        "import time",
        "import unittest",
        "import urllib.error",
        "import urllib.request",
        "",
        f'BASE_URL = os.environ.get("HARSCOPE_BASE_URL", "{default_origin}").rstrip("/")',
        'AUTH_HEADER = os.environ.get("HARSCOPE_AUTH_HEADER", "")',
        "",
        "",
        "class GeneratedApiContractTests(unittest.TestCase):",
        '    """Set HARSCOPE_LIVE=1 to execute live contract assertions against BASE_URL."""',
        "",
        "    def _request(self, method: str, path: str, body: str = \"\") -> tuple[int, str, float]:",
        "        headers = {\"Accept\": \"application/json\"}",
        "        if AUTH_HEADER:",
        "            headers[\"Authorization\"] = AUTH_HEADER",
        "        data = None",
        "        if body:",
        "            headers[\"Content-Type\"] = \"application/json\"",
        "            data = body.encode(\"utf-8\")",
        "        req = urllib.request.Request(BASE_URL + path, data=data, headers=headers, method=method)",
        "        start = time.perf_counter()",
        "        try:",
        "            with urllib.request.urlopen(req, timeout=15) as resp:",
        "                elapsed_ms = (time.perf_counter() - start) * 1000.0",
        "                return resp.status, resp.read().decode(\"utf-8\", errors=\"replace\"), elapsed_ms",
        "        except urllib.error.HTTPError as err:",
        "            elapsed_ms = (time.perf_counter() - start) * 1000.0",
        "            return err.code, err.read().decode(\"utf-8\", errors=\"replace\"), elapsed_ms",
        "",
    ]

    if not cases:
        lines.extend(
            [
                "    def test_placeholder_no_2xx_api_routes(self) -> None:",
                "        self.assertTrue(True)",
                "",
            ]
        )
    else:
        for idx, case in enumerate(cases, start=1):
            tname = f"test_{idx:02d}_{case['name'] or 'route'}"
            lines.extend(
                [
                    f"    @unittest.skipUnless(os.environ.get('HARSCOPE_LIVE') == '1', 'Set HARSCOPE_LIVE=1 to run live contract checks')",
                    f"    def {tname}(self) -> None:",
                    f"        status, body, elapsed_ms = self._request({case['method']!r}, {case['path']!r}, {case['post_body']!r})",
                    f"        self.assertEqual(status, {case['expected_status']})",
                    f"        self.assertLessEqual(elapsed_ms, {case['budget_ms']}, f'Latency budget exceeded: {{elapsed_ms:.1f}} ms')",
                ]
            )
            if case["expected_keys"]:
                lines.extend(
                    [
                        "        payload = json.loads(body)",
                        "        self.assertIsInstance(payload, dict)",
                        f"        for key in {case['expected_keys']!r}:",
                        "            self.assertIn(key, payload)",
                    ]
                )
            lines.append("")

    lines.extend(
        [
            'if __name__ == "__main__":',
            "    unittest.main(verbosity=2)",
            "",
        ]
    )
    return "\n".join(lines)


def export_sarif(report: CaptureReport) -> dict[str, Any]:
    """Export findings in SARIF 2.1.0 format compatible with GitHub Code Scanning."""
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for f in report.findings:
        rules.append(
            {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.message},
                "help": {"text": f.recommendation},
                "properties": {"tags": ["har", "network", f.pillar, f.severity]},
            }
        )
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Fix: {f.recommendation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": report.summary.source_file},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "pillar": f.pillar,
                    "severity": f.severity,
                    "affected_entry_indices": f.affected_entries,
                    "evidence": f.evidence,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HARScope",
                        "version": "1.0.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


def export_markdown_report(report: CaptureReport) -> str:
    """Export a clean PR/Jira-ready Markdown diagnostic summary."""
    s = report.summary
    lines = [
        f"# HARScope Diagnostic Report: {s.source_file}",
        "",
        f"**Verdict:** `{s.verdict}` | **Health Score:** `{s.health_score}/100` "
        f"(Performance `{s.performance_score}`, Reliability `{s.reliability_score}`, Security `{s.security_score}`)",
        "",
        "## Capture Overview",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Primary Host | `{s.primary_host or 'N/A'}` |",
        f"| Total Requests | {s.total_requests} |",
        f"| Total Duration | {s.total_duration_ms:.0f} ms |",
        f"| Transfer Size | {s.total_transfer_bytes / 1024:.1f} KB |",
        f"| p50 / p95 / p99 Latency | {s.p50_ms:.0f} ms / {s.p95_ms:.0f} ms / {s.p99_ms:.0f} ms |",
        f"| Average TTFB | {s.avg_ttfb_ms:.0f} ms |",
        f"| Errors (4xx / 5xx / Failed) | {s.error_4xx_count} / {s.error_5xx_count} / {s.failed_count} ({s.error_rate_pct:.1f}%) |",
        f"| Third-Party Weight | {s.third_party_requests} reqs ({s.third_party_bytes_pct:.1f}% bytes) |",
        "",
        f"## Prioritized Findings ({len(report.findings)})",
        "",
    ]
    if not report.findings:
        lines.append("No performance, reliability, or security issues detected.")
        lines.append("")
    else:
        for f in report.findings:
            lines.append(f"### [{f.severity.upper()}] {f.rule_id}: {f.title}")
            lines.append(f"- **Pillar:** {f.pillar}")
            lines.append(f"- **Detail:** {f.message}")
            lines.append(f"- **Fix:** {f.recommendation}")
            if f.evidence:
                lines.append("- **Evidence:**")
                for ev in f.evidence[:4]:
                    lines.append(f"  - `{ev}`")
            lines.append("")

    lines.extend(
        [
            "## Slowest Normalized Endpoints",
            "",
            "| Route | Host | Count | Errors | p50 (ms) | p95 (ms) | Transfer (KB) |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for ep in report.endpoints[:10]:
        lines.append(
            f"| `{ep.route_key}` | `{ep.host}` | {ep.count} | {ep.error_count} | "
            f"{ep.p50_ms:.0f} | {ep.p95_ms:.0f} | {ep.total_transfer_bytes / 1024:.1f} |"
        )
    lines.append("")
    return "\n".join(lines)


def export_diff_markdown(diff: DiffReport) -> str:
    """Export a concise release-vs-release Markdown regression summary."""
    lines = [
        f"# HARScope Release Diff: {diff.baseline_file} vs {diff.candidate_file}",
        "",
        f"**Gate Verdict:** `{diff.verdict}` | **Health Delta:** `{diff.score_delta:+d}` "
        f"| **p95 Delta:** `{diff.p95_delta_ms:+.0f} ms ({diff.p95_delta_pct:+.1f}%)` "
        f"| **Transfer Delta:** `{diff.transfer_delta_bytes / 1024:+.1f} KB ({diff.transfer_delta_pct:+.1f}%)`",
        "",
        "## Regressions Detected",
        "",
    ]
    if not diff.regressions:
        lines.append("No regressions detected.")
    else:
        for reg in diff.regressions:
            lines.append(f"- **[{reg['severity'].upper()}] {reg['route']}**: {reg['detail']}")
    lines.extend(
        [
            "",
            "## Endpoint Comparison",
            "",
            "| Status | Route | Reqs (Base -> Cand) | p95 ms (Base -> Cand) | Delta |",
            "| :--- | :--- | ---: | ---: | ---: |",
        ]
    )
    for r in diff.route_deltas[:15]:
        lines.append(
            f"| `{r.status.upper()}` | `{r.route_key}` | {r.baseline_count} -> {r.candidate_count} | "
            f"{r.baseline_p95_ms:.0f} -> {r.candidate_p95_ms:.0f} | {r.p95_delta_ms:+.0f} ms |"
        )
    lines.append("")
    return "\n".join(lines)
