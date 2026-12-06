"""Self-contained offline interactive HTML5 + SVG Studios for HARScope."""

from __future__ import annotations

import html
import json
from typing import Any

from models import CaptureReport, DiffReport

_BASE_CSS = """
:root {
  --bg: oklch(0.985 0.004 85);
  --surface: oklch(1 0 0);
  --surface-alt: oklch(0.972 0.005 85);
  --border: oklch(0.89 0.008 85);
  --border-subtle: oklch(0.935 0.006 85);
  --ink: oklch(0.18 0.012 255);
  --ink-muted: oklch(0.47 0.012 255);
  --ink-faint: oklch(0.62 0.01 255);
  --accent: oklch(0.50 0.17 258);
  --accent-soft: oklch(0.95 0.025 258);
  --pass: oklch(0.50 0.14 162);
  --pass-bg: oklch(0.95 0.03 162);
  --warn: oklch(0.58 0.16 65);
  --warn-bg: oklch(0.96 0.035 75);
  --fail: oklch(0.54 0.20 22);
  --fail-bg: oklch(0.96 0.03 22);
  --p-blocked: #cbd5e1;
  --p-dns: #0284c7;
  --p-tcp: #f59e0b;
  --p-tls: #7c3aed;
  --p-send: #64748b;
  --p-wait: #2563eb;
  --p-recv: #10b981;
  --font-sans: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
  --font-mono: 'JetBrains Mono', 'Cascadia Mono', 'SFMono-Regular', ui-monospace, monospace;
}
[data-theme="dark"] {
  --bg: oklch(0.155 0.01 258);
  --surface: oklch(0.19 0.012 258);
  --surface-alt: oklch(0.22 0.013 258);
  --border: oklch(0.29 0.014 258);
  --border-subtle: oklch(0.24 0.012 258);
  --ink: oklch(0.94 0.006 85);
  --ink-muted: oklch(0.70 0.01 258);
  --ink-faint: oklch(0.54 0.01 258);
  --accent: oklch(0.68 0.15 255);
  --accent-soft: oklch(0.25 0.04 258);
  --pass: oklch(0.72 0.14 162);
  --pass-bg: oklch(0.24 0.04 162);
  --warn: oklch(0.78 0.14 70);
  --warn-bg: oklch(0.26 0.04 65);
  --fail: oklch(0.70 0.18 22);
  --fail-bg: oklch(0.25 0.05 22);
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 13.5px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
.topbar {
  position: sticky;
  top: 0;
  z-index: 30;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  padding: 14px 32px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 20px;
}
.brand-group { display: flex; align-items: baseline; gap: 14px; min-width: 0; }
.eyebrow {
  font-size: 11px;
  font-weight: 800;
  letter-spacing: 0.11em;
  color: var(--accent);
  text-transform: uppercase;
  white-space: nowrap;
}
.title {
  font-size: 18px;
  font-weight: 700;
  letter-spacing: -0.02em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.subtitle { color: var(--ink-muted); font-size: 12.5px; white-space: nowrap; }
.header-right { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 6px;
  font-size: 11.5px;
  font-weight: 700;
  letter-spacing: 0.04em;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--ink);
}
.badge.pass { color: var(--pass); background: var(--pass-bg); border-color: color-mix(in oklch, var(--pass) 30%, transparent); }
.badge.warn { color: var(--warn); background: var(--warn-bg); border-color: color-mix(in oklch, var(--warn) 30%, transparent); }
.badge.fail { color: var(--fail); background: var(--fail-bg); border-color: color-mix(in oklch, var(--fail) 30%, transparent); }
.badge.accent { color: var(--accent); background: var(--accent-soft); border-color: color-mix(in oklch, var(--accent) 25%, transparent); }
.btn {
  appearance: none;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 12px;
  font-weight: 600;
  padding: 6px 12px;
  border-radius: 6px;
  cursor: pointer;
}
.btn:hover { background: var(--surface-alt); }
.btn.active { background: var(--accent); color: #ffffff; border-color: var(--accent); }
.container { max-width: 1720px; margin: 0 auto; padding: 24px 32px 56px; }
.kpi-strip {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
  margin-bottom: 20px;
}
.kpi-cell {
  padding: 16px 20px;
  border-right: 1px solid var(--border-subtle);
}
.kpi-cell:last-child { border-right: none; }
.kpi-label {
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-muted);
  margin-bottom: 6px;
}
.kpi-val {
  font-size: 25px;
  font-weight: 800;
  letter-spacing: -0.03em;
  line-height: 1.1;
}
.kpi-sub { font-size: 11.5px; color: var(--ink-muted); margin-top: 5px; }
.pillar-row {
  display: grid;
  grid-template-columns: 280px 1fr;
  gap: 24px;
  align-items: center;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 24px;
  margin-bottom: 20px;
}
.pillar-bars { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; }
.pbar-head { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; margin-bottom: 6px; }
.pbar-track { height: 7px; border-radius: 99px; background: var(--border-subtle); overflow: hidden; }
.pbar-fill { height: 100%; border-radius: 99px; }
.tabs {
  display: flex;
  gap: 4px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 18px;
}
.tab-btn {
  appearance: none;
  border: none;
  background: transparent;
  color: var(--ink-muted);
  font-family: var(--font-sans);
  font-size: 13px;
  font-weight: 600;
  padding: 10px 16px;
  border-bottom: 2px solid transparent;
  cursor: pointer;
}
.tab-btn.active { color: var(--accent); border-bottom-color: var(--accent); }
.panel { display: none; }
.panel.active { display: block; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 14px;
}
.toolbar-left, .toolbar-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.search-input {
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--ink);
  font-family: var(--font-sans);
  font-size: 12.5px;
  padding: 6px 12px;
  border-radius: 6px;
  min-width: 260px;
}
.legend { display: flex; align-items: center; gap: 14px; font-size: 11.5px; color: var(--ink-muted); }
.leg-item { display: inline-flex; align-items: center; gap: 5px; }
.leg-dot { width: 10px; height: 10px; border-radius: 2px; display: inline-block; }
.table-wrap {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
}
table { width: 100%; border-collapse: collapse; }
th {
  text-align: left;
  font-size: 10.5px;
  font-weight: 700;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--ink-muted);
  background: var(--surface-alt);
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
}
td {
  padding: 8px 12px;
  border-bottom: 1px solid var(--border-subtle);
  vertical-align: middle;
}
tr:last-child td { border-bottom: none; }
tbody tr.wf-row { cursor: pointer; }
tbody tr.wf-row:hover { background: var(--surface-alt); }
tbody tr.wf-row.selected { background: var(--accent-soft); }
.st-pill {
  display: inline-block;
  padding: 2px 7px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
}
.st-2xx { color: var(--pass); background: var(--pass-bg); }
.st-3xx { color: var(--warn); background: var(--warn-bg); }
.st-4xx, .st-5xx, .st-0 { color: var(--fail); background: var(--fail-bg); }
.path-cell { max-width: 390px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.host-sub { font-size: 11px; color: var(--ink-muted); display: block; }
.wf-bar-wrap {
  position: relative;
  height: 18px;
  width: 100%;
  min-width: 360px;
  background: repeating-linear-gradient(
    to right,
    transparent,
    transparent calc(20% - 1px),
    var(--border-subtle) calc(20% - 1px),
    var(--border-subtle) 20%
  );
  border-radius: 3px;
}
.wf-seg { position: absolute; top: 3px; height: 12px; border-radius: 2px; min-width: 2px; }
.drawer {
  margin-top: 16px;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 22px;
  display: none;
}
.drawer.open { display: block; }
.drawer-grid { display: grid; grid-template-columns: 1.2fr 1fr; gap: 24px; margin-top: 12px; }
.kv-table td { padding: 4px 8px; font-size: 12px; }
.finding-list {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  overflow: hidden;
}
.finding-row {
  padding: 16px 22px;
  border-bottom: 1px solid var(--border-subtle);
  display: grid;
  grid-template-columns: 110px 1fr 120px;
  gap: 18px;
  align-items: start;
}
.finding-row:last-child { border-bottom: none; }
.sev-tag {
  display: inline-block;
  padding: 3px 8px;
  border-radius: 5px;
  font-size: 10.5px;
  font-weight: 800;
  letter-spacing: 0.06em;
  text-transform: uppercase;
}
.sev-critical, .sev-high { color: var(--fail); background: var(--fail-bg); }
.sev-medium { color: var(--warn); background: var(--warn-bg); }
.sev-low { color: var(--ink-muted); background: var(--surface-alt); }
.ev-list { margin-top: 8px; padding-left: 16px; color: var(--ink-muted); font-size: 12px; }
.ev-list li { margin-bottom: 3px; }
.fix-box {
  margin-top: 8px;
  padding: 8px 12px;
  background: var(--surface-alt);
  border-left: 3px solid var(--accent);
  font-size: 12.5px;
}
.split-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
.section-box {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 18px 22px;
}
.section-title {
  font-size: 12px;
  font-weight: 800;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-muted);
  margin-bottom: 14px;
}
.hbar-row {
  display: grid;
  grid-template-columns: 200px 1fr 90px;
  align-items: center;
  gap: 12px;
  padding: 7px 0;
  border-bottom: 1px solid var(--border-subtle);
}
.hbar-row:last-child { border-bottom: none; }
.hbar-track { height: 10px; border-radius: 99px; background: var(--border-subtle); overflow: hidden; }
.hbar-fill { height: 100%; border-radius: 99px; }
@media (max-width: 1100px) {
  .kpi-strip { grid-template-columns: repeat(3, 1fr); }
  .pillar-row, .split-2, .drawer-grid { grid-template-columns: 1fr; }
}
"""


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _fmt_bytes(num: float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(val) < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num:.0f} B"


def _verdict_cls(verdict: str) -> str:
    return verdict.lower() if verdict.lower() in ("pass", "warn", "fail") else "warn"


def render_inspect_html(report: CaptureReport) -> str:
    """Render a complete, zero-CDN interactive HTML5 + SVG Network Waterfall Studio."""
    s = report.summary
    redacted_total = sum(report.redaction_counts.values())

    # Build lightweight JSON payload for interactive waterfall & detail drawer
    entries_payload: list[dict[str, Any]] = []
    for e in report.entries:
        entries_payload.append(
            {
                "index": e.index,
                "method": e.method,
                "status": e.status,
                "status_text": e.status_text,
                "host": e.host,
                "path": e.path,
                "url": e.url,
                "route_template": e.route_template,
                "resource_type": e.resource_type,
                "mime_type": e.mime_type,
                "transfer_size": e.transfer_size,
                "response_body_size": e.response_body_size,
                "content_encoding": e.content_encoding or "none",
                "cache_control": e.cache_control or "missing",
                "is_third_party": e.is_third_party,
                "start_offset_ms": round(e.start_offset_ms, 2),
                "timings": e.timings.to_dict(),
                "request_headers": {k: v[0] for k, v in list(e.request_headers.items())[:14]},
                "response_headers": {k: v[0] for k, v in list(e.response_headers.items())[:14]},
            }
        )

    findings_html_parts: list[str] = []
    if not report.findings:
        findings_html_parts.append(
            '<div class="finding-row"><div><span class="badge pass">CLEAN</span></div>'
            '<div><strong>All 16 offline rules passed.</strong><div class="subtitle">No performance, reliability, or security issues detected.</div></div>'
            '<div class="mono" style="text-align:right">0 penalty</div></div>'
        )
    else:
        for f in report.findings:
            ev_items = "".join(f"<li class='mono'>{_esc(ev)}</li>" for ev in f.evidence[:6])
            ev_block = f"<ul class='ev-list'>{ev_items}</ul>" if ev_items else ""
            findings_html_parts.append(
                f"""<div class="finding-row">
                  <div>
                    <span class="sev-tag sev-{_esc(f.severity)}">{_esc(f.severity)}</span>
                    <div class="mono" style="margin-top:6px;font-size:12px;color:var(--ink-muted)">{_esc(f.rule_id)}</div>
                    <div style="font-size:11px;color:var(--ink-faint);text-transform:uppercase;margin-top:2px">{_esc(f.pillar)}</div>
                  </div>
                  <div>
                    <div style="font-size:15px;font-weight:700">{_esc(f.title)}</div>
                    <div style="margin-top:4px;color:var(--ink-muted)">{_esc(f.message)}</div>
                    {ev_block}
                    <div class="fix-box"><strong>Remediation:</strong> {_esc(f.recommendation)}</div>
                  </div>
                  <div class="mono" style="text-align:right;font-size:12px;color:var(--ink-muted)">
                    <div>-{f.impact_score} pts</div>
                    <div style="margin-top:4px">{len(f.affected_entries)} req(s)</div>
                  </div>
                </div>"""
            )

    endpoints_rows = []
    for ep in report.endpoints:
        err_cls = "st-5xx" if ep.error_count > 0 else "st-2xx"
        endpoints_rows.append(
            f"""<tr>
              <td class="mono" style="font-weight:600">{_esc(ep.route_key)}</td>
              <td class="mono" style="color:var(--ink-muted)">{_esc(ep.host)}</td>
              <td class="mono">{ep.count}</td>
              <td><span class="st-pill {err_cls} mono">{ep.error_count}</span></td>
              <td class="mono">{ep.p50_ms:.0f} ms</td>
              <td class="mono" style="font-weight:700">{ep.p95_ms:.0f} ms</td>
              <td class="mono">{ep.p99_ms:.0f} ms</td>
              <td class="mono">{ep.avg_wait_ms:.0f} ms</td>
              <td class="mono">{_fmt_bytes(ep.total_transfer_bytes)}</td>
            </tr>"""
        )

    max_dom_bytes = max((d["transfer_bytes"] for d in report.domains), default=1) or 1
    domain_bars = []
    for d in report.domains[:12]:
        pct_w = max(2.0, (d["transfer_bytes"] / max_dom_bytes) * 100.0)
        bar_col = "var(--warn)" if d["is_third_party"] else "var(--accent)"
        tag = "3P" if d["is_third_party"] else "1P"
        domain_bars.append(
            f"""<div class="hbar-row">
              <div class="mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{_esc(d['host'])}">
                <span class="badge" style="padding:1px 5px;font-size:10px;margin-right:6px">{tag}</span>{_esc(d['host'])}
              </div>
              <div class="hbar-track"><div class="hbar-fill" style="width:{pct_w:.1f}%;background:{bar_col}"></div></div>
              <div class="mono" style="text-align:right;font-size:12px">{_fmt_bytes(d['transfer_bytes'])} ({d['requests']})</div>
            </div>"""
        )

    max_res_bytes = max((r["transfer_bytes"] for r in report.resource_breakdown), default=1) or 1
    res_bars = []
    for r in report.resource_breakdown:
        pct_w = max(2.0, (r["transfer_bytes"] / max_res_bytes) * 100.0)
        res_bars.append(
            f"""<div class="hbar-row">
              <div class="mono" style="text-transform:uppercase;font-weight:600">{_esc(r['resource_type'])}</div>
              <div class="hbar-track"><div class="hbar-fill" style="width:{pct_w:.1f}%;background:var(--pass)"></div></div>
              <div class="mono" style="text-align:right;font-size:12px">{_fmt_bytes(r['transfer_bytes'])} ({r['requests']})</div>
            </div>"""
        )

    redaction_pills = (
        "".join(
            f'<span class="badge mono">{_esc(k)}: {v}</span> '
            for k, v in report.redaction_counts.items()
        )
        or '<span class="badge pass">No raw secrets detected in capture</span>'
    )

    data_json = json.dumps(
        {
            "total_duration_ms": max(s.total_duration_ms, 1.0),
            "entries": entries_payload,
        }
    ).replace("</", "<\\/")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>HARScope Studio -- {_esc(s.source_file)}</title>
<style>{_BASE_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand-group">
    <span class="eyebrow">HARScope Studio</span>
    <span class="title">{_esc(s.source_file)}</span>
    <span class="subtitle mono">{_esc(s.primary_host or 'offline capture')}  |  {_esc(s.creator)}</span>
  </div>
  <div class="header-right">
    <span class="badge accent mono">Score {s.health_score}/100</span>
    <span class="badge mono">{redacted_total} Redacted</span>
    <span class="badge {_verdict_cls(s.verdict)}">{_esc(s.verdict)}</span>
    <button class="btn" id="themeToggle" type="button">Dark Theme</button>
  </div>
</header>

<main class="container">
  <section class="kpi-strip">
    <div class="kpi-cell">
      <div class="kpi-label">Total Requests</div>
      <div class="kpi-val mono">{s.total_requests}</div>
      <div class="kpi-sub mono">{s.third_party_requests} third-party calls</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Waterfall Span</div>
      <div class="kpi-val mono">{s.total_duration_ms:.0f} ms</div>
      <div class="kpi-sub mono">avg TTFB {s.avg_ttfb_ms:.0f} ms</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">p95 Latency</div>
      <div class="kpi-val mono">{s.p95_ms:.0f} ms</div>
      <div class="kpi-sub mono">p50 {s.p50_ms:.0f} ms | p99 {s.p99_ms:.0f} ms</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Transfer Weight</div>
      <div class="kpi-val mono">{_fmt_bytes(s.total_transfer_bytes)}</div>
      <div class="kpi-sub mono">{s.third_party_bytes_pct:.1f}% external hosts</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Error Rate</div>
      <div class="kpi-val mono">{s.error_rate_pct:.1f}%</div>
      <div class="kpi-sub mono">{s.error_4xx_count} 4xx | {s.error_5xx_count} 5xx | {s.failed_count} fail</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Compression &amp; Cache</div>
      <div class="kpi-val mono">{s.compressed_text_pct:.0f}%</div>
      <div class="kpi-sub mono">static cached: {s.cached_static_pct:.0f}%</div>
    </div>
  </section>

  <section class="pillar-row">
    <div>
      <div class="kpi-label">Composite Health Verdict</div>
      <div style="display:flex;align-items:baseline;gap:10px">
        <span class="mono" style="font-size:32px;font-weight:800">{s.health_score}</span>
        <span class="subtitle">/ 100 across 16 rules</span>
      </div>
    </div>
    <div class="pillar-bars">
      <div>
        <div class="pbar-head"><span>Performance (45%)</span><span class="mono">{s.performance_score}/100</span></div>
        <div class="pbar-track"><div class="pbar-fill" style="width:{s.performance_score}%;background:var(--accent)"></div></div>
      </div>
      <div>
        <div class="pbar-head"><span>Reliability (30%)</span><span class="mono">{s.reliability_score}/100</span></div>
        <div class="pbar-track"><div class="pbar-fill" style="width:{s.reliability_score}%;background:var(--pass)"></div></div>
      </div>
      <div>
        <div class="pbar-head"><span>Security &amp; Privacy (25%)</span><span class="mono">{s.security_score}/100</span></div>
        <div class="pbar-track"><div class="pbar-fill" style="width:{s.security_score}%;background:#7c3aed"></div></div>
      </div>
    </div>
  </section>

  <nav class="tabs" role="tablist">
    <button class="tab-btn active" data-tab="waterfall" type="button">Waterfall Timeline ({s.total_requests})</button>
    <button class="tab-btn" data-tab="diagnostics" type="button">Diagnostics &amp; Security ({len(report.findings)})</button>
    <button class="tab-btn" data-tab="endpoints" type="button">Normalized Endpoints ({len(report.endpoints)})</button>
    <button class="tab-btn" data-tab="domains" type="button">Domains &amp; Payload ({len(report.domains)})</button>
  </nav>

  <section class="panel active" id="panel-waterfall">
    <div class="toolbar">
      <div class="toolbar-left">
        <input class="search-input" id="wfSearch" type="search" placeholder="Filter by path, host, method, status..."/>
        <button class="btn active" data-filter-type="all" type="button">All</button>
        <button class="btn" data-filter-type="api" type="button">API</button>
        <button class="btn" data-filter-type="script" type="button">Scripts</button>
        <button class="btn" data-filter-type="document" type="button">Docs</button>
        <button class="btn" data-filter-type="errors" type="button">Errors</button>
        <button class="btn" data-filter-type="slow" type="button">Slow &gt;= 400ms</button>
      </div>
      <div class="toolbar-right legend">
        <span class="leg-item"><i class="leg-dot" style="background:var(--p-dns)"></i>DNS</span>
        <span class="leg-item"><i class="leg-dot" style="background:var(--p-tcp)"></i>TCP</span>
        <span class="leg-item"><i class="leg-dot" style="background:var(--p-tls)"></i>TLS</span>
        <span class="leg-item"><i class="leg-dot" style="background:var(--p-wait)"></i>TTFB/Wait</span>
        <span class="leg-item"><i class="leg-dot" style="background:var(--p-recv)"></i>Download</span>
      </div>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th style="width:46px">#</th>
            <th style="width:68px">Method</th>
            <th style="width:70px">Status</th>
            <th>Endpoint &amp; Host</th>
            <th style="width:88px">Type</th>
            <th style="width:94px">Size</th>
            <th style="width:88px">Time</th>
            <th style="width:42%">Timing Waterfall (0 ms -- {s.total_duration_ms:.0f} ms)</th>
          </tr>
        </thead>
        <tbody id="wfBody"></tbody>
      </table>
    </div>
    <div class="drawer" id="detailDrawer"></div>
  </section>

  <section class="panel" id="panel-diagnostics">
    <div class="section-box" style="margin-bottom:18px">
      <div class="section-title">Offline Secret &amp; PII Redaction Manifest</div>
      <div>{redaction_pills}</div>
    </div>
    <div class="finding-list">
      {''.join(findings_html_parts)}
    </div>
  </section>

  <section class="panel" id="panel-endpoints">
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Normalized Route Template</th>
            <th>Host</th>
            <th>Calls</th>
            <th>Errors</th>
            <th>p50</th>
            <th>p95</th>
            <th>p99</th>
            <th>Avg TTFB</th>
            <th>Total Transfer</th>
          </tr>
        </thead>
        <tbody>
          {''.join(endpoints_rows)}
        </tbody>
      </table>
    </div>
  </section>

  <section class="panel" id="panel-domains">
    <div class="split-2">
      <div class="section-box">
        <div class="section-title">Transfer Weight by Host (1P vs 3P)</div>
        {''.join(domain_bars)}
      </div>
      <div class="section-box">
        <div class="section-title">Transfer Weight by Resource Type</div>
        {''.join(res_bars)}
      </div>
    </div>
  </section>
</main>

<script>
const DATA = {data_json};
let activeFilter = "all";
let selectedIdx = null;

function esc(s) {{
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
}}
function fmtBytes(n) {{
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n/1024).toFixed(1) + " KB";
  return (n/1048576).toFixed(2) + " MB";
}}
function statusClass(st) {{
  if (st >= 200 && st < 300) return "st-2xx";
  if (st >= 300 && st < 400) return "st-3xx";
  return "st-5xx";
}}
function el(tag, attrs, text) {{
  const node = document.createElement(tag);
  if (attrs) {{
    for (const [k, v] of Object.entries(attrs)) {{
      if (k === "className") node.className = v;
      else if (k === "style") node.setAttribute("style", v);
      else node.setAttribute(k, v);
    }}
  }}
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}}
function renderWaterfall() {{
  const q = (document.getElementById("wfSearch").value || "").toLowerCase().trim();
  const body = document.getElementById("wfBody");
  const span = DATA.total_duration_ms;
  const frag = document.createDocumentFragment();
  let count = 0;
  for (const e of DATA.entries) {{
    if (activeFilter === "api" && e.resource_type !== "api") continue;
    if (activeFilter === "script" && e.resource_type !== "script") continue;
    if (activeFilter === "document" && e.resource_type !== "document") continue;
    if (activeFilter === "errors" && !(e.status === 0 || e.status >= 400)) continue;
    if (activeFilter === "slow" && e.timings.total_ms < 400) continue;
    if (q && !(e.path.toLowerCase().includes(q) || e.host.toLowerCase().includes(q) || e.method.toLowerCase().includes(q) || String(e.status).includes(q))) continue;

    count += 1;
    const tr = el("tr", {{ className: "wf-row" + (selectedIdx === e.index ? " selected" : ""), "data-idx": String(e.index) }});
    tr.appendChild(el("td", {{ className: "mono", style: "color:var(--ink-faint)" }}, e.index));
    tr.appendChild(el("td", {{ className: "mono", style: "font-weight:700" }}, e.method));
    const tdSt = el("td");
    tdSt.appendChild(el("span", {{ className: "st-pill " + statusClass(e.status) + " mono" }}, e.status));
    tr.appendChild(tdSt);

    const tdPath = el("td", {{ className: "path-cell", title: e.url }});
    tdPath.appendChild(el("span", {{ className: "mono" }}, e.path));
    tdPath.appendChild(el("span", {{ className: "host-sub" }}, e.host + (e.is_third_party ? " (3P)" : "")));
    tr.appendChild(tdPath);

    tr.appendChild(el("td", {{ className: "mono", style: "font-size:11.5px;color:var(--ink-muted)" }}, e.resource_type));
    tr.appendChild(el("td", {{ className: "mono" }}, fmtBytes(e.transfer_size)));
    tr.appendChild(el("td", {{ className: "mono", style: "font-weight:700" }}, e.timings.total_ms.toFixed(0) + " ms"));

    const tdBar = el("td");
    const barWrap = el("div", {{ className: "wf-bar-wrap" }});
    let cur = e.start_offset_ms;
    const t = e.timings;
    const segs = [
      [t.blocked_ms, "var(--p-blocked)"],
      [t.dns_ms, "var(--p-dns)"],
      [t.connect_ms, "var(--p-tcp)"],
      [t.ssl_ms, "var(--p-tls)"],
      [t.send_ms, "var(--p-send)"],
      [t.wait_ms, "var(--p-wait)"],
      [t.receive_ms, "var(--p-recv)"]
    ];
    for (const [dur, col] of segs) {{
      if (dur <= 0) continue;
      const left = Math.min(99, (cur / span) * 100);
      const width = Math.max(0.4, Math.min(100 - left, (dur / span) * 100));
      barWrap.appendChild(el("span", {{
        className: "wf-seg",
        style: `left:${{left.toFixed(2)}}%;width:${{width.toFixed(2)}}%;background:${{col}}`
      }}));
      cur += dur;
    }}
    tdBar.appendChild(barWrap);
    tr.appendChild(tdBar);
    frag.appendChild(tr);
  }}
  if (count === 0) {{
    const emptyTr = el("tr");
    emptyTr.appendChild(el("td", {{ colspan: "8", style: "text-align:center;padding:24px;color:var(--ink-muted)" }}, "No matching requests."));
    frag.appendChild(emptyTr);
  }}
  body.replaceChildren(frag);
}}
function showDrawer(idx) {{
  const e = DATA.entries.find(x => x.index === idx);
  const drawer = document.getElementById("detailDrawer");
  if (!e) {{ drawer.classList.remove("open"); return; }}
  selectedIdx = idx;
  renderWaterfall();
  const t = e.timings;

  const head = el("div", {{ style: "display:flex;justify-content:space-between;align-items:center" }});
  const headLeft = el("div");
  headLeft.appendChild(el("span", {{ className: "badge accent mono" }}, `#${{e.index}} ${{e.method}} ${{e.status}}`));
  headLeft.appendChild(el("strong", {{ className: "mono", style: "margin-left:10px" }}, e.url));
  const closeBtn = el("button", {{ className: "btn", type: "button" }}, "Close");
  closeBtn.addEventListener("click", () => {{
    drawer.classList.remove("open");
    selectedIdx = null;
    renderWaterfall();
  }});
  head.appendChild(headLeft);
  head.appendChild(closeBtn);

  const grid = el("div", {{ className: "drawer-grid" }});
  const leftCol = el("div");
  leftCol.appendChild(el("div", {{ className: "section-title" }}, "Timing Breakdown (ms)"));
  const timingTbl = el("table", {{ className: "kv-table" }});
  const pairs = [
    ["Blocked", `${{t.blocked_ms}} ms`, "DNS Lookup", `${{t.dns_ms}} ms`],
    ["TCP Connect", `${{t.connect_ms}} ms`, "TLS Handshake", `${{t.ssl_ms}} ms`],
    ["Request Send", `${{t.send_ms}} ms`, "TTFB / Wait", `${{t.wait_ms}} ms`],
    ["Download", `${{t.receive_ms}} ms`, "Total Time", `${{t.total_ms}} ms`],
    ["Encoding", e.content_encoding, "Cache-Control", e.cache_control]
  ];
  for (const [k1, v1, k2, v2] of pairs) {{
    const r = el("tr");
    r.appendChild(el("td", null, k1));
    r.appendChild(el("td", {{ className: "mono" }}, v1));
    r.appendChild(el("td", null, k2));
    r.appendChild(el("td", {{ className: "mono" }}, v2));
    timingTbl.appendChild(r);
  }}
  leftCol.appendChild(timingTbl);

  const rightCol = el("div");
  rightCol.appendChild(el("div", {{ className: "section-title" }}, "Sanitized Response Headers"));
  const hdrTbl = el("table", {{ className: "kv-table" }});
  const hdrEntries = Object.entries(e.response_headers);
  if (hdrEntries.length === 0) {{
    const r = el("tr");
    r.appendChild(el("td", null, "No headers"));
    hdrTbl.appendChild(r);
  }} else {{
    for (const [k, v] of hdrEntries) {{
      const r = el("tr");
      r.appendChild(el("td", {{ className: "mono", style: "color:var(--ink-muted)" }}, k));
      r.appendChild(el("td", {{ className: "mono" }}, v));
      hdrTbl.appendChild(r);
    }}
  }}
  rightCol.appendChild(hdrTbl);
  grid.appendChild(leftCol);
  grid.appendChild(rightCol);

  drawer.replaceChildren(head, grid);
  drawer.classList.add("open");
}}
document.getElementById("wfBody").addEventListener("click", (ev) => {{
  const tr = ev.target.closest("tr.wf-row");
  if (tr) showDrawer(Number(tr.dataset.idx));
}});
document.getElementById("wfSearch").addEventListener("input", renderWaterfall);
document.querySelectorAll("[data-filter-type]").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll("[data-filter-type]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filterType;
    renderWaterfall();
  }});
}});
function activateTab(name) {{
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach(p => p.classList.toggle("active", p.id === "panel-" + name));
}}
document.querySelectorAll(".tab-btn").forEach(btn => {{
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
}});
const toggleBtn = document.getElementById("themeToggle");
toggleBtn.addEventListener("click", () => {{
  const dark = document.documentElement.getAttribute("data-theme") === "dark";
  document.documentElement.setAttribute("data-theme", dark ? "light" : "dark");
  toggleBtn.textContent = dark ? "Dark Theme" : "Light Theme";
}});
const params = new URLSearchParams(window.location.search);
if (params.get("theme") === "dark") {{
  document.documentElement.setAttribute("data-theme", "dark");
  toggleBtn.textContent = "Light Theme";
}}
const reqTab = params.get("tab") || window.location.hash.replace("#", "");
if (["waterfall", "diagnostics", "endpoints", "domains"].includes(reqTab)) {{
  activateTab(reqTab);
}}
renderWaterfall();
</script>
</body>
</html>
"""


def render_diff_html(diff: DiffReport) -> str:
    """Render a complete, zero-CDN interactive Release Regression Diff Studio."""
    bs = diff.baseline_summary
    cs = diff.candidate_summary

    def _delta_badge(val: float, suffix: str, invert_good: bool = True) -> str:
        if abs(val) < 0.01:
            return f'<span class="badge mono">0{suffix}</span>'
        is_bad = (val > 0) if invert_good else (val < 0)
        cls = "fail" if is_bad else "pass"
        sign = "+" if val > 0 else ""
        return f'<span class="badge {cls} mono">{sign}{val:.1f}{suffix}</span>'

    reg_items = "".join(
        f"""<div style="padding:10px 0;border-bottom:1px solid var(--border-subtle)">
          <span class="sev-tag sev-{_esc(r['severity'])}">{_esc(r['severity'])}</span>
          <strong class="mono" style="margin-left:8px">{_esc(r['route'])}</strong>
          <div style="margin-top:4px;color:var(--ink-muted)">{_esc(r['detail'])}</div>
        </div>"""
        for r in diff.regressions
    ) or '<div style="color:var(--pass);font-weight:600">No performance or reliability regressions detected.</div>'

    imp_items = "".join(
        f"""<div style="padding:10px 0;border-bottom:1px solid var(--border-subtle)">
          <span class="badge pass">IMPROVED</span>
          <strong class="mono" style="margin-left:8px">{_esc(i['route'])}</strong>
          <div style="margin-top:4px;color:var(--ink-muted)">{_esc(i['detail'])}</div>
        </div>"""
        for i in diff.improvements
    ) or '<div style="color:var(--ink-muted)">No major latency improvements recorded in this release.</div>'

    # Top route delta bar chart (pure HTML/CSS precision bars)
    chart_candidates = [r for r in diff.route_deltas if r.baseline_p95_ms > 0 or r.candidate_p95_ms > 0][:10]
    max_p95 = max((max(r.baseline_p95_ms, r.candidate_p95_ms) for r in chart_candidates), default=1.0) or 1.0
    chart_rows = []
    for r in chart_candidates:
        bw = max(2.0, (r.baseline_p95_ms / max_p95) * 100.0)
        cw = max(2.0, (r.candidate_p95_ms / max_p95) * 100.0)
        c_col = "var(--fail)" if r.status in ("broken", "regressed") else ("var(--pass)" if r.status == "improved" else "var(--accent)")
        chart_rows.append(
            f"""<div style="padding:8px 0;border-bottom:1px solid var(--border-subtle)">
              <div style="display:flex;justify-content:space-between;font-size:12px;margin-bottom:5px">
                <span class="mono" style="font-weight:600">{_esc(r.route_key)}</span>
                <span class="mono" style="color:var(--ink-muted)">{r.baseline_p95_ms:.0f} ms -&gt; <strong>{r.candidate_p95_ms:.0f} ms</strong> ({r.p95_delta_ms:+.0f} ms)</span>
              </div>
              <div class="hbar-track" style="height:6px;margin-bottom:4px"><div class="hbar-fill" style="width:{bw:.1f}%;background:var(--ink-faint)"></div></div>
              <div class="hbar-track" style="height:8px"><div class="hbar-fill" style="width:{cw:.1f}%;background:{c_col}"></div></div>
            </div>"""
        )

    table_rows = []
    for r in diff.route_deltas:
        badge_cls = "fail" if r.status in ("broken", "regressed") else ("pass" if r.status == "improved" else "warn" if r.status == "added" else "")
        table_rows.append(
            f"""<tr>
              <td><span class="badge {badge_cls} mono">{_esc(r.status.upper())}</span></td>
              <td class="mono" style="font-weight:600">{_esc(r.route_key)}</td>
              <td class="mono" style="color:var(--ink-muted)">{_esc(r.host)}</td>
              <td class="mono">{r.baseline_count} -&gt; {r.candidate_count}</td>
              <td class="mono">{r.baseline_p95_ms:.0f} ms -&gt; {r.candidate_p95_ms:.0f} ms</td>
              <td class="mono" style="font-weight:700">{r.p95_delta_ms:+.0f} ms ({r.p95_delta_pct:+.0f}%)</td>
              <td class="mono">{r.bytes_delta / 1024:+.1f} KB</td>
              <td class="mono">{r.baseline_errors} -&gt; {r.candidate_errors}</td>
            </tr>"""
        )

    tp_text = ", ".join(diff.new_third_party_hosts) if diff.new_third_party_hosts else "None"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>HARScope Release Diff -- {_esc(diff.baseline_file)} vs {_esc(diff.candidate_file)}</title>
<style>{_BASE_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand-group">
    <span class="eyebrow">HARScope Release Diff</span>
    <span class="title">{_esc(diff.baseline_file)} vs {_esc(diff.candidate_file)}</span>
  </div>
  <div class="header-right">
    <span class="badge accent mono">Score {bs.health_score} -&gt; {cs.health_score} ({diff.score_delta:+d})</span>
    <span class="badge {_verdict_cls(diff.verdict)}">GATE: {_esc(diff.verdict)}</span>
    <button class="btn" id="themeToggle" type="button">Dark Theme</button>
  </div>
</header>

<main class="container">
  <section class="kpi-strip">
    <div class="kpi-cell">
      <div class="kpi-label">Health Score</div>
      <div class="kpi-val mono">{bs.health_score} -&gt; {cs.health_score}</div>
      <div class="kpi-sub">{_delta_badge(float(diff.score_delta), " pts", invert_good=False)}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">p95 Latency</div>
      <div class="kpi-val mono">{cs.p95_ms:.0f} ms</div>
      <div class="kpi-sub">{_delta_badge(diff.p95_delta_pct, "%")} ({diff.p95_delta_ms:+.0f} ms)</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Transfer Weight</div>
      <div class="kpi-val mono">{_fmt_bytes(cs.total_transfer_bytes)}</div>
      <div class="kpi-sub">{_delta_badge(diff.transfer_delta_pct, "%")}</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">Total Requests</div>
      <div class="kpi-val mono">{bs.total_requests} -&gt; {cs.total_requests}</div>
      <div class="kpi-sub mono">{diff.request_count_delta:+d} requests</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">HTTP Errors</div>
      <div class="kpi-val mono">{diff.error_count_delta:+d}</div>
      <div class="kpi-sub mono">{bs.error_4xx_count + bs.error_5xx_count} -&gt; {cs.error_4xx_count + cs.error_5xx_count} total</div>
    </div>
    <div class="kpi-cell">
      <div class="kpi-label">New 3P Hosts</div>
      <div class="kpi-val mono">{len(diff.new_third_party_hosts)}</div>
      <div class="kpi-sub mono" title="{_esc(tp_text)}" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{_esc(tp_text)}</div>
    </div>
  </section>

  <section class="split-2" style="margin-bottom:20px">
    <div class="section-box">
      <div class="section-title">Detected Regressions ({len(diff.regressions)})</div>
      {reg_items}
      <div class="section-title" style="margin-top:18px">Improvements ({len(diff.improvements)})</div>
      {imp_items}
    </div>
    <div class="section-box">
      <div class="section-title">Endpoint p95 Latency Shift (Gray = Baseline, Color = Candidate)</div>
      {''.join(chart_rows)}
    </div>
  </section>

  <section class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Status</th>
          <th>Normalized Route</th>
          <th>Host</th>
          <th>Calls</th>
          <th>p95 Latency</th>
          <th>p95 Delta</th>
          <th>Transfer Delta</th>
          <th>Errors</th>
        </tr>
      </thead>
      <tbody>
        {''.join(table_rows)}
      </tbody>
    </table>
  </section>
</main>
<script>
const toggleBtn = document.getElementById("themeToggle");
toggleBtn.addEventListener("click", () => {{
  const dark = document.documentElement.getAttribute("data-theme") === "dark";
  document.documentElement.setAttribute("data-theme", dark ? "light" : "dark");
  toggleBtn.textContent = dark ? "Dark Theme" : "Light Theme";
}});
if (new URLSearchParams(window.location.search).get("theme") === "dark") {{
  document.documentElement.setAttribute("data-theme", "dark");
  toggleBtn.textContent = "Light Theme";
}}
</script>
</body>
</html>
"""
