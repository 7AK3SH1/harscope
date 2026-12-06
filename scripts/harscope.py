#!/usr/bin/env python3
"""HARScope CLI -- Offline HAR Network Waterfall Debugger & API Trace Studio."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

# Ensure sibling imports work cleanly whether invoked directly or via python -m
_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from analyzer import analyze_har_data
from differ import diff_reports
from exporters import (
    export_curl_script,
    export_diff_markdown,
    export_markdown_report,
    export_openapi,
    export_sarif,
    export_unittest_suite,
)
from html_report import render_diff_html, render_inspect_html
from parser import load_har_json
from sanitizer import sanitize_har_data
from svg_charts import render_scorecard_svg, render_waterfall_svg


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _cmd_inspect(args: argparse.Namespace) -> int:
    raw_har = load_har_json(args.har)
    report = analyze_har_data(
        raw_har,
        source_file=Path(args.har).name,
        primary_host=args.primary_host,
    )

    written: dict[str, str] = {}
    if args.html:
        out = Path(args.html)
        _write_text(out, render_inspect_html(report))
        written["html"] = str(out)
    if args.json:
        out = Path(args.json)
        _write_json(out, report.to_dict(include_entries=not args.compact))
        written["json"] = str(out)
    if args.md:
        out = Path(args.md)
        _write_text(out, export_markdown_report(report))
        written["markdown"] = str(out)
    if args.sarif:
        out = Path(args.sarif)
        _write_json(out, export_sarif(report))
        written["sarif"] = str(out)
    if args.scorecard_svg:
        out = Path(args.scorecard_svg)
        _write_text(out, render_scorecard_svg(report))
        written["scorecard_svg"] = str(out)
    if args.waterfall_svg:
        out = Path(args.waterfall_svg)
        _write_text(out, render_waterfall_svg(report, max_rows=args.max_svg_rows))
        written["waterfall_svg"] = str(out)

    stdout_payload = {
        "command": "inspect",
        "summary": report.summary.to_dict(),
        "findings_count": len(report.findings),
        "top_findings": [
            {"rule_id": f.rule_id, "severity": f.severity, "title": f.title, "message": f.message}
            for f in report.findings[:8]
        ],
        "redaction_counts": report.redaction_counts,
        "outputs": written,
    }
    print(json.dumps(stdout_payload, indent=2))

    if args.fail_on_gate:
        if report.summary.verdict == "FAIL" or (args.strict and report.summary.verdict != "PASS"):
            return 2
    return 0


def _cmd_sanitize(args: argparse.Namespace) -> int:
    raw_har = load_har_json(args.har)
    clean_har, counts = sanitize_har_data(
        raw_har,
        strip_response_bodies=args.strip_bodies,
        redact_pii=not args.keep_pii,
    )
    out = Path(args.output)
    _write_json(out, clean_har)
    payload = {
        "command": "sanitize",
        "source": str(args.har),
        "output": str(out),
        "total_redactions": sum(counts.values()),
        "redaction_counts": counts,
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    base_har = load_har_json(args.baseline)
    cand_har = load_har_json(args.candidate)
    base_rep = analyze_har_data(base_har, source_file=Path(args.baseline).name, primary_host=args.primary_host)
    cand_rep = analyze_har_data(cand_har, source_file=Path(args.candidate).name, primary_host=args.primary_host)
    diff = diff_reports(
        base_rep,
        cand_rep,
        max_p95_regression_pct=args.max_p95_pct,
        max_transfer_regression_pct=args.max_transfer_pct,
        min_score_delta=args.min_score_delta,
    )

    written: dict[str, str] = {}
    if args.html:
        out = Path(args.html)
        _write_text(out, render_diff_html(diff))
        written["html"] = str(out)
    if args.json:
        out = Path(args.json)
        _write_json(out, diff.to_dict())
        written["json"] = str(out)
    if args.md:
        out = Path(args.md)
        _write_text(out, export_diff_markdown(diff))
        written["markdown"] = str(out)

    stdout_payload = {
        "command": "diff",
        "verdict": diff.verdict,
        "score_delta": diff.score_delta,
        "p95_delta_ms": round(diff.p95_delta_ms, 2),
        "p95_delta_pct": round(diff.p95_delta_pct, 2),
        "transfer_delta_bytes": diff.transfer_delta_bytes,
        "transfer_delta_pct": round(diff.transfer_delta_pct, 2),
        "regressions_count": len(diff.regressions),
        "regressions": diff.regressions[:8],
        "outputs": written,
    }
    print(json.dumps(stdout_payload, indent=2))

    if args.fail_on_regression and diff.verdict == "FAIL":
        return 2
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    raw_har = load_har_json(args.har)
    report = analyze_har_data(raw_har, source_file=Path(args.har).name, primary_host=args.primary_host)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(args.har).stem
    written: dict[str, str] = {}

    formats = set(args.formats)
    if "all" in formats:
        formats = {"openapi", "curl", "tests", "sarif", "md", "html", "svg", "sanitized"}

    if "sanitized" in formats:
        clean_har, _ = sanitize_har_data(raw_har, strip_response_bodies=False, redact_pii=True)
        p = out_dir / f"{stem}.sanitized.har"
        _write_json(p, clean_har)
        written["sanitized_har"] = str(p)
    if "openapi" in formats:
        p = out_dir / f"{stem}.openapi.json"
        _write_json(p, export_openapi(report, include_third_party=args.include_third_party))
        written["openapi"] = str(p)
    if "curl" in formats:
        p = out_dir / f"{stem}.replay.sh"
        _write_text(p, export_curl_script(report, api_only=not args.all_requests))
        written["curl"] = str(p)
    if "tests" in formats:
        p = out_dir / f"test_{stem}_api.py"
        _write_text(p, export_unittest_suite(report))
        written["tests"] = str(p)
    if "sarif" in formats:
        p = out_dir / f"{stem}.sarif.json"
        _write_json(p, export_sarif(report))
        written["sarif"] = str(p)
    if "md" in formats:
        p = out_dir / f"{stem}.report.md"
        _write_text(p, export_markdown_report(report))
        written["markdown"] = str(p)
    if "html" in formats:
        p = out_dir / f"{stem}.studio.html"
        _write_text(p, render_inspect_html(report))
        written["html"] = str(p)
    if "svg" in formats:
        p1 = out_dir / f"{stem}.scorecard.svg"
        p2 = out_dir / f"{stem}.waterfall.svg"
        _write_text(p1, render_scorecard_svg(report))
        _write_text(p2, render_waterfall_svg(report))
        written["scorecard_svg"] = str(p1)
        written["waterfall_svg"] = str(p2)

    print(
        json.dumps(
            {
                "command": "export",
                "source": str(args.har),
                "verdict": report.summary.verdict,
                "health_score": report.summary.health_score,
                "outputs": written,
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="harscope",
        description="Offline HAR 1.2 Network Waterfall Debugger, Secret Sanitizer & API Trace Studio.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_insp = sub.add_parser("inspect", help="Analyze a HAR capture and emit HTML/SVG/JSON/SARIF/Markdown reports.")
    p_insp.add_argument("har", help="Path to input .har (or .har.gz) file.")
    p_insp.add_argument("--primary-host", help="Override inferred first-party host.")
    p_insp.add_argument("--html", help="Write interactive single-file HTML waterfall studio.")
    p_insp.add_argument("--json", help="Write structured diagnostic JSON report.")
    p_insp.add_argument("--md", help="Write PR/Jira-ready Markdown diagnostic report.")
    p_insp.add_argument("--sarif", help="Write SARIF 2.1.0 report for GitHub Code Scanning.")
    p_insp.add_argument("--scorecard-svg", help="Write standalone 1200x430 SVG scorecard.")
    p_insp.add_argument("--waterfall-svg", help="Write standalone embeddable SVG waterfall.")
    p_insp.add_argument("--max-svg-rows", type=int, default=18, help="Max rows in standalone SVG waterfall.")
    p_insp.add_argument("--compact", action="store_true", help="Omit per-entry array in JSON output.")
    p_insp.add_argument("--fail-on-gate", action="store_true", help="Exit 2 when verdict is FAIL.")
    p_insp.add_argument("--strict", action="store_true", help="With --fail-on-gate, also exit 2 on WARN.")
    p_insp.set_defaults(func=_cmd_inspect)

    p_san = sub.add_parser("sanitize", help="Strip secrets, tokens, cookies, and PII from a HAR file offline.")
    p_san.add_argument("har", help="Path to input .har file.")
    p_san.add_argument("-o", "--output", required=True, help="Path for sanitized output .har file.")
    p_san.add_argument("--strip-bodies", action="store_true", help="Also strip all response body text.")
    p_san.add_argument("--keep-pii", action="store_true", help="Keep emails and card-like numbers; redact auth secrets only.")
    p_san.set_defaults(func=_cmd_sanitize)

    p_diff = sub.add_parser("diff", help="Compare baseline vs candidate HAR captures for release regressions.")
    p_diff.add_argument("baseline", help="Path to baseline .har capture.")
    p_diff.add_argument("candidate", help="Path to candidate .har capture.")
    p_diff.add_argument("--primary-host", help="Override inferred first-party host.")
    p_diff.add_argument("--html", help="Write interactive HTML release diff studio.")
    p_diff.add_argument("--json", help="Write structured diff JSON.")
    p_diff.add_argument("--md", help="Write Markdown release diff summary.")
    p_diff.add_argument("--max-p95-pct", type=float, default=20.0, help="Max allowed p95 regression percent.")
    p_diff.add_argument("--max-transfer-pct", type=float, default=20.0, help="Max allowed transfer growth percent.")
    p_diff.add_argument("--min-score-delta", type=int, default=-10, help="Fail if health score drops by this many points or more.")
    p_diff.add_argument("--fail-on-regression", action="store_true", help="Exit 2 when diff gate verdict is FAIL.")
    p_diff.set_defaults(func=_cmd_diff)

    p_exp = sub.add_parser("export", help="Export OpenAPI 3.1, curl replay script, unittest suite, SARIF, HTML, and SVG artifacts.")
    p_exp.add_argument("har", help="Path to input .har file.")
    p_exp.add_argument("-o", "--out-dir", required=True, help="Output directory for generated developer artifacts.")
    p_exp.add_argument(
        "--formats",
        nargs="+",
        default=["all"],
        choices=["all", "openapi", "curl", "tests", "sarif", "md", "html", "svg", "sanitized"],
        help="Artifact formats to generate.",
    )
    p_exp.add_argument("--primary-host", help="Override inferred first-party host.")
    p_exp.add_argument("--include-third-party", action="store_true", help="Include third-party API hosts in OpenAPI output.")
    p_exp.add_argument("--all-requests", action="store_true", help="Include non-API static requests in curl export.")
    p_exp.set_defaults(func=_cmd_export)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
