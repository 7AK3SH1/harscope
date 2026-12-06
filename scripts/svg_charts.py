"""Standalone publication-grade SVG generators for PRs, Jira, and postmortems."""

from __future__ import annotations

import html
import math

from models import CaptureReport


def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _fmt_bytes(num: float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(val) < 1024.0 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num:.0f} B"


def _verdict_colors(verdict: str) -> tuple[str, str, str]:
    if verdict == "PASS":
        return ("#0f766e", "#ecfdf5", "#99f6e4")
    if verdict == "WARN":
        return ("#b45309", "#fffbeb", "#fde68a")
    return ("#be123c", "#fff1f2", "#fecdd3")


def render_scorecard_svg(report: CaptureReport) -> str:
    """Render a crisp 1200x430 standalone SVG health scorecard."""
    s = report.summary
    accent, pill_bg, pill_border = _verdict_colors(s.verdict)

    # Circular gauge geometry
    cx, cy, r = 138, 222, 74
    circumference = 2.0 * math.pi * r
    dash_filled = circumference * (max(0, min(100, s.health_score)) / 100.0)
    dash_rest = circumference - dash_filled

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in report.findings:
        if f.severity in sev_counts:
            sev_counts[f.severity] += 1

    pillars = [
        ("Performance", s.performance_score, "#2563eb"),
        ("Reliability", s.reliability_score, "#0f766e"),
        ("Security", s.security_score, "#7c3aed"),
    ]
    pillar_svg: list[str] = []
    for idx, (label, score, color) in enumerate(pillars):
        py = 148 + idx * 54
        bar_w = int(260 * (score / 100.0))
        pillar_svg.append(
            f'<text x="275" y="{py}" font-size="13" font-weight="600" fill="#334155">{label}</text>'
            f'<text x="535" y="{py}" font-size="13" font-weight="700" fill="#0f172a" text-anchor="end">{score}/100</text>'
            f'<rect x="275" y="{py + 10}" width="260" height="8" rx="4" fill="#e2e8f0"/>'
            f'<rect x="275" y="{py + 10}" width="{bar_w}" height="8" rx="4" fill="{color}"/>'
        )

    kpis = [
        ("REQUESTS", str(s.total_requests), f"{s.third_party_requests} third-party"),
        ("TOTAL DURATION", f"{s.total_duration_ms:.0f} ms", f"avg TTFB {s.avg_ttfb_ms:.0f} ms"),
        ("P95 LATENCY", f"{s.p95_ms:.0f} ms", f"p50 {s.p50_ms:.0f} ms / p99 {s.p99_ms:.0f} ms"),
        ("TRANSFER SIZE", _fmt_bytes(s.total_transfer_bytes), f"{s.third_party_bytes_pct:.1f}% external"),
        ("ERROR RATE", f"{s.error_rate_pct:.1f}%", f"{s.error_4xx_count} 4xx / {s.error_5xx_count} 5xx"),
        ("COMPRESSION", f"{s.compressed_text_pct:.0f}%", f"static cache {s.cached_static_pct:.0f}%"),
    ]
    kpi_svg: list[str] = []
    for idx, (label, val, sub) in enumerate(kpis):
        col = idx % 3
        row = idx // 3
        kx = 595 + col * 192
        ky = 136 + row * 116
        kpi_svg.append(
            f'<rect x="{kx}" y="{ky}" width="176" height="96" rx="8" fill="#f8fafc" stroke="#e2e8f0" stroke-width="1"/>'
            f'<text x="{kx + 16}" y="{ky + 26}" font-size="10.5" font-weight="600" letter-spacing="0.06em" fill="#64748b">{_esc(label)}</text>'
            f'<text x="{kx + 16}" y="{ky + 58}" font-size="23" font-weight="700" fill="#0f172a">{_esc(val)}</text>'
            f'<text x="{kx + 16}" y="{ky + 80}" font-size="11" fill="#64748b">{_esc(sub)}</text>'
        )

    sev_badges = [
        ("CRITICAL", sev_counts["critical"], "#be123c", "#fff1f2"),
        ("HIGH", sev_counts["high"], "#c2410c", "#fff7ed"),
        ("MEDIUM", sev_counts["medium"], "#b45309", "#fffbeb"),
        ("LOW", sev_counts["low"], "#475569", "#f1f5f9"),
    ]
    badge_svg: list[str] = []
    for idx, (lbl, cnt, fg, bg) in enumerate(sev_badges):
        col = idx % 2
        row = idx // 2
        bx = 275 + col * 134
        by = 314 + row * 38
        badge_svg.append(
            f'<rect x="{bx}" y="{by}" width="126" height="30" rx="6" fill="{bg}" stroke="#e2e8f0" stroke-width="1"/>'
            f'<text x="{bx + 12}" y="{by + 19}" font-size="10.5" font-weight="700" fill="{fg}">{lbl}</text>'
            f'<text x="{bx + 114}" y="{by + 19}" font-size="12" font-weight="700" fill="{fg}" text-anchor="end">{cnt}</text>'
        )

    redacted_total = sum(report.redaction_counts.values())

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 430" width="1200" height="430" role="img" aria-label="HARScope Diagnostic Scorecard">
  <defs>
    <style>
      text {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }}
    </style>
  </defs>
  <rect x="0" y="0" width="1200" height="430" rx="14" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
  <rect x="0" y="0" width="1200" height="84" rx="14" fill="#f8fafc"/>
  <rect x="0" y="70" width="1200" height="14" fill="#f8fafc"/>
  <line x1="0" y1="84" x2="1200" y2="84" stroke="#e2e8f0" stroke-width="1"/>

  <text x="36" y="38" font-size="11" font-weight="700" letter-spacing="0.1em" fill="#2563eb">HARSCOPE DIAGNOSTIC SCORECARD</text>
  <text x="36" y="64" font-size="20" font-weight="700" fill="#0f172a">{_esc(s.source_file)}  |  {_esc(s.primary_host or 'local capture')}</text>

  <rect x="920" y="24" width="136" height="34" rx="17" fill="#f1f5f9" stroke="#cbd5e1" stroke-width="1"/>
  <text x="988" y="45" font-size="11.5" font-weight="600" fill="#334155" text-anchor="middle">{redacted_total} Redacted</text>

  <rect x="1070" y="24" width="96" height="34" rx="17" fill="{pill_bg}" stroke="{pill_border}" stroke-width="1.2"/>
  <text x="1118" y="46" font-size="13" font-weight="800" letter-spacing="0.06em" fill="{accent}" text-anchor="middle">{_esc(s.verdict)}</text>

  <!-- Gauge -->
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="#e2e8f0" stroke-width="14"/>
  <circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{accent}" stroke-width="14"
          stroke-dasharray="{dash_filled:.2f} {dash_rest:.2f}" stroke-linecap="round"
          transform="rotate(-90 {cx} {cy})"/>
  <text x="{cx}" y="{cy + 8}" font-size="42" font-weight="800" fill="#0f172a" text-anchor="middle">{s.health_score}</text>
  <text x="{cx}" y="{cy + 30}" font-size="12" font-weight="600" letter-spacing="0.08em" fill="#64748b" text-anchor="middle">HEALTH / 100</text>
  <text x="{cx}" y="352" font-size="11.5" fill="#64748b" text-anchor="middle">16 Offline Rules Checked</text>

  <line x1="244" y1="112" x2="244" y2="390" stroke="#e2e8f0" stroke-width="1"/>
  <line x1="566" y1="112" x2="566" y2="390" stroke="#e2e8f0" stroke-width="1"/>

  <text x="275" y="122" font-size="11" font-weight="700" letter-spacing="0.08em" fill="#64748b">PILLAR BREAKDOWN</text>
  {''.join(pillar_svg)}

  <text x="275" y="302" font-size="11" font-weight="700" letter-spacing="0.08em" fill="#64748b">FINDINGS BY SEVERITY</text>
  {''.join(badge_svg)}

  <text x="595" y="122" font-size="11" font-weight="700" letter-spacing="0.08em" fill="#64748b">KEY TELEMETRY</text>
  {''.join(kpi_svg)}

  <text x="36" y="408" font-size="11" fill="#94a3b8">Generated offline by HARScope v1.0.0 -- zero external dependencies, secrets redacted before export</text>
</svg>
"""


def render_waterfall_svg(report: CaptureReport, max_rows: int = 18) -> str:
    """Render a crisp embeddable SVG network waterfall of key requests."""
    entries = report.entries[:max_rows]
    s = report.summary
    row_h = 34
    top_y = 124
    chart_x = 560
    chart_w = 770
    height = top_y + max(len(entries), 1) * row_h + 62
    total_span = max(s.total_duration_ms, 1.0)

    phase_colors = [
        ("DNS", "#0284c7"),
        ("TCP", "#f59e0b"),
        ("TLS", "#7c3aed"),
        ("TTFB/Wait", "#2563eb"),
        ("Download", "#10b981"),
    ]

    grid_svg: list[str] = []
    for tick_i in range(6):
        frac = tick_i / 5.0
        gx = chart_x + frac * chart_w
        ms_lbl = f"{total_span * frac:.0f} ms"
        grid_svg.append(
            f'<line x1="{gx:.1f}" y1="{top_y - 10}" x2="{gx:.1f}" y2="{height - 36}" stroke="#e2e8f0" stroke-width="1" stroke-dasharray="3 3"/>'
            f'<text x="{gx:.1f}" y="{top_y - 18}" font-size="10.5" fill="#64748b" text-anchor="middle">{ms_lbl}</text>'
        )

    rows_svg: list[str] = []
    for idx, e in enumerate(entries):
        ry = top_y + idx * row_h
        bg = "#f8fafc" if idx % 2 == 1 else "#ffffff"
        st_color = "#0f766e" if 200 <= e.status < 300 else ("#b45309" if 300 <= e.status < 400 else "#be123c")
        st_bg = "#ecfdf5" if 200 <= e.status < 300 else ("#fffbeb" if 300 <= e.status < 400 else "#fff1f2")
        short_path = (e.path if len(e.path) <= 44 else e.path[:41] + "...")

        rows_svg.append(
            f'<rect x="20" y="{ry}" width="1360" height="{row_h}" fill="{bg}"/>'
            f'<line x1="20" y1="{ry + row_h}" x2="1380" y2="{ry + row_h}" stroke="#f1f5f9" stroke-width="1"/>'
            f'<text x="34" y="{ry + 21}" font-size="11" font-weight="700" fill="#475569">{_esc(e.method[:4])}</text>'
            f'<rect x="94" y="{ry + 7}" width="44" height="20" rx="4" fill="{st_bg}"/>'
            f'<text x="116" y="{ry + 21}" font-size="11" font-weight="700" fill="{st_color}" text-anchor="middle">{e.status}</text>'
            f'<text x="152" y="{ry + 21}" font-size="11.5" fill="#0f172a">{_esc(short_path)}</text>'
            f'<text x="536" y="{ry + 21}" font-size="11" fill="#64748b" text-anchor="end">{_fmt_bytes(e.transfer_size)}</text>'
        )

        # Stacked timing bars
        cur_ms = e.start_offset_ms
        t = e.timings
        segments = [
            (t.blocked_ms, "#cbd5e1"),
            (t.dns_ms, "#0284c7"),
            (t.connect_ms, "#f59e0b"),
            (t.ssl_ms, "#7c3aed"),
            (t.send_ms, "#64748b"),
            (t.wait_ms, "#2563eb"),
            (t.receive_ms, "#10b981"),
        ]
        for dur, col in segments:
            if dur <= 0.0:
                continue
            sx = chart_x + (cur_ms / total_span) * chart_w
            sw = max(2.0, (dur / total_span) * chart_w)
            rows_svg.append(
                f'<rect x="{sx:.1f}" y="{ry + 10}" width="{sw:.1f}" height="14" rx="2" fill="{col}"/>'
            )
            cur_ms += dur

        end_x = min(chart_x + chart_w - 4, chart_x + ((e.start_offset_ms + t.total_ms) / total_span) * chart_w + 6)
        label_anchor = "start" if end_x < chart_x + chart_w - 58 else "end"
        label_x = end_x if label_anchor == "start" else chart_x + chart_w - 4
        rows_svg.append(
            f'<text x="{label_x:.1f}" y="{ry + 21}" font-size="10.5" font-weight="600" fill="#334155" text-anchor="{label_anchor}">{t.total_ms:.0f} ms</text>'
        )

    legend_svg: list[str] = []
    lx = 880
    for lbl, col in phase_colors:
        legend_svg.append(
            f'<rect x="{lx}" y="30" width="12" height="12" rx="3" fill="{col}"/>'
            f'<text x="{lx + 18}" y="40" font-size="11.5" font-weight="600" fill="#334155">{lbl}</text>'
        )
        lx += 96

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1400 {height}" width="1400" height="{height}" role="img" aria-label="HARScope Network Waterfall">
  <defs>
    <style>
      text {{ font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }}
    </style>
  </defs>
  <rect x="0" y="0" width="1400" height="{height}" rx="12" fill="#ffffff" stroke="#cbd5e1" stroke-width="1.5"/>
  <rect x="0" y="0" width="1400" height="72" rx="12" fill="#f8fafc"/>
  <rect x="0" y="58" width="1400" height="14" fill="#f8fafc"/>
  <line x1="0" y1="72" x2="1400" y2="72" stroke="#e2e8f0" stroke-width="1"/>

  <text x="32" y="30" font-size="10.5" font-weight="700" letter-spacing="0.1em" fill="#2563eb">HARSCOPE NETWORK WATERFALL</text>
  <text x="32" y="54" font-size="17" font-weight="700" fill="#0f172a">{_esc(s.source_file)}  --  Top {len(entries)} of {s.total_requests} Requests ({s.total_duration_ms:.0f} ms span)</text>
  {''.join(legend_svg)}

  <text x="34" y="{top_y - 18}" font-size="10.5" font-weight="700" letter-spacing="0.06em" fill="#64748b">METHOD</text>
  <text x="94" y="{top_y - 18}" font-size="10.5" font-weight="700" letter-spacing="0.06em" fill="#64748b">STATUS</text>
  <text x="152" y="{top_y - 18}" font-size="10.5" font-weight="700" letter-spacing="0.06em" fill="#64748b">ENDPOINT PATH</text>
  <text x="536" y="{top_y - 18}" font-size="10.5" font-weight="700" letter-spacing="0.06em" fill="#64748b" text-anchor="end">SIZE</text>

  {''.join(grid_svg)}
  {''.join(rows_svg)}

  <text x="32" y="{height - 14}" font-size="11" fill="#94a3b8">Verdict: {_esc(s.verdict)} ({s.health_score}/100)  |  p95: {s.p95_ms:.0f} ms  |  Transfer: {_fmt_bytes(s.total_transfer_bytes)}  |  Generated offline by HARScope</text>
</svg>
"""
