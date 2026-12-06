"""Comprehensive unit, integration, CLI, and hygiene tests for HARScope."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
EXAMPLES_DIR = REPO_ROOT / "examples"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from analyzer import analyze_har_data, percentile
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
from parser import load_har_json, normalize_route_path, parse_har_data
from sanitizer import redact_text, sanitize_har_data
from svg_charts import render_scorecard_svg, render_waterfall_svg

EMOJI_RE = re.compile(
    "[\U0001F300-\U0001FAFF\U00002700-\U000027BF\U0001F1E6-\U0001F1FF]"
)


class ParserAndMathTests(unittest.TestCase):
    def test_route_template_normalization(self) -> None:
        self.assertEqual(
            normalize_route_path("/api/v1/orders/550e8400-e29b-41d4-a716-446655440000"),
            "/api/v1/orders/{uuid}",
        )
        self.assertEqual(normalize_route_path("/api/v1/inventory/48291"), "/api/v1/inventory/{id}")
        self.assertEqual(normalize_route_path("/api/v1/cart/ord_99104"), "/api/v1/cart/{id}")
        self.assertEqual(
            normalize_route_path("/api/v1/blobs/9f8e7d6c5b4a3210abcdef12"),
            "/api/v1/blobs/{hash}",
        )
        self.assertEqual(normalize_route_path("/api/v1/reports/2026-11-22"), "/api/v1/reports/{date}")

    def test_percentile_math(self) -> None:
        self.assertEqual(percentile([], 95), 0.0)
        self.assertEqual(percentile([42.0], 95), 42.0)
        self.assertAlmostEqual(percentile([10.0, 20.0, 30.0, 40.0, 50.0], 50), 30.0)
        self.assertAlmostEqual(percentile([10.0, 20.0, 30.0, 40.0, 50.0], 95), 48.0)

    def test_gzip_har_loading(self) -> None:
        src = (EXAMPLES_DIR / "checkout_baseline_v1.har").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            gz_path = Path(tmp) / "sample.har.gz"
            gz_path.write_bytes(gzip.compress(src))
            loaded = load_har_json(gz_path)
            self.assertIn("log", loaded)
            self.assertGreater(len(loaded["log"]["entries"]), 5)

    def test_invalid_har_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.har"
            bad.write_text('{"not_a_log": true}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_har_json(bad)


class SanitizerTests(unittest.TestCase):
    def test_sanitizer_strips_secrets_and_preserves_cookie_attributes(self) -> None:
        raw = load_har_json(EXAMPLES_DIR / "checkout_regression_v2.har")
        clean, counts = sanitize_har_data(raw)
        dumped = json.dumps(clean)

        # Raw synthetic secrets must never survive sanitization
        self.assertNotIn("demo_synthetic_key_44821", dumped)
        self.assertNotIn("synthetic_demo_sig", dumped)
        self.assertNotIn("demo_sess_insecure_772", dumped)
        self.assertNotIn("alex.rivera@example.test", dumped)
        self.assertGreater(sum(counts.values()), 10)

        # Set-Cookie flags remain intact for security auditing
        doc_entry = next(e for e in clean["log"]["entries"] if e["request"]["url"].endswith("/checkout") and e["response"]["status"] == 200)
        sc_vals = [h["value"] for h in doc_entry["response"]["headers"] if h["name"].lower() == "set-cookie"]
        self.assertTrue(sc_vals)
        self.assertIn("Path=/", sc_vals[0])
        self.assertIn("[REDACTED:COOKIE:", sc_vals[0])

    def test_strip_response_bodies_option(self) -> None:
        raw = load_har_json(EXAMPLES_DIR / "checkout_baseline_v1.har")
        clean, counts = sanitize_har_data(raw, strip_response_bodies=True)
        self.assertGreater(counts.get("stripped_bodies", 0), 0)
        texts = [e["response"]["content"].get("text", "") for e in clean["log"]["entries"]]
        self.assertIn("[STRIPPED_BY_HARSCOPE]", texts)

    def test_luhn_card_and_pem_redaction(self) -> None:
        from collections import Counter

        counts: Counter[str] = Counter()
        sample = (
            "Card 4111-1111-1111-1111 and "
            "-----BEGIN RSA PRIVATE KEY-----\nMIIFAKEKEYDATA\n-----END RSA PRIVATE KEY-----"
        )
        redacted = redact_text(sample, counts)
        self.assertIn("[REDACTED:CARD:****1111]", redacted)
        self.assertIn("[REDACTED:PRIVATE_KEY:", redacted)
        self.assertEqual(counts["payment_cards"], 1)
        self.assertEqual(counts["private_keys"], 1)


class AnalyzerAndRulesTests(unittest.TestCase):
    def test_baseline_capture_passes_cleanly(self) -> None:
        raw = load_har_json(EXAMPLES_DIR / "checkout_baseline_v1.har")
        report = analyze_har_data(raw, source_file="checkout_baseline_v1.har")
        self.assertEqual(report.summary.verdict, "PASS")
        self.assertGreaterEqual(report.summary.health_score, 90)
        self.assertEqual(report.summary.primary_host, "shop.northstar.example")
        self.assertEqual(len(report.findings), 0)

    def test_regression_capture_triggers_expected_rules(self) -> None:
        raw = load_har_json(EXAMPLES_DIR / "checkout_regression_v2.har")
        report = analyze_har_data(raw, source_file="checkout_regression_v2.har")
        rule_ids = {f.rule_id for f in report.findings}

        expected_rules = {
            "HS001",  # slow TTFB
            "HS002",  # high p95
            "HS003",  # N+1 inventory burst
            "HS004",  # uncompressed assets
            "HS005",  # oversized JS/PNG
            "HS006",  # missing static cache
            "HS007",  # 2-hop redirect chain
            "HS008",  # CORS preflight overhead
            "HS010",  # 502 server error
            "HS011",  # 404 client error
            "HS013",  # query string api_key leak
            "HS014",  # cleartext HTTP pixel
            "HS015",  # missing security headers
            "HS016",  # insecure session cookie
        }
        missing = expected_rules - rule_ids
        self.assertFalse(missing, f"Expected rules not triggered: {missing}")
        self.assertEqual(report.summary.verdict, "FAIL")
        self.assertLess(report.summary.health_score, 55)

        # Ensure report JSON never leaks raw secrets
        report_json = json.dumps(report.to_dict())
        self.assertNotIn("demo_synthetic_key_44821", report_json)
        self.assertNotIn("synthetic_demo_sig", report_json)

    def test_zero_status_aborted_request_triggers_hs012(self) -> None:
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "startedDateTime": "2026-11-22T12:00:00.000Z",
                        "time": 120,
                        "request": {"method": "GET", "url": "https://app.example/api/ping", "headers": []},
                        "response": {"status": 0, "statusText": "", "headers": [], "content": {"size": 0, "mimeType": ""}},
                        "timings": {"wait": 120},
                    }
                ],
            }
        }
        report = analyze_har_data(har)
        self.assertIn("HS012", {f.rule_id for f in report.findings})
        self.assertEqual(report.summary.failed_count, 1)

    def test_heavy_third_party_triggers_hs009(self) -> None:
        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "startedDateTime": "2026-11-22T12:00:00.000Z",
                        "time": 40,
                        "request": {"method": "GET", "url": "https://app.example/", "headers": []},
                        "response": {
                            "status": 200,
                            "statusText": "OK",
                            "headers": [{"name": "Content-Type", "value": "text/html"}],
                            "content": {"size": 5000, "mimeType": "text/html"},
                            "_transferSize": 5000,
                        },
                        "timings": {"wait": 40},
                    },
                    {
                        "startedDateTime": "2026-11-22T12:00:00.050Z",
                        "time": 90,
                        "request": {"method": "GET", "url": "https://cdn.vendor.example/sdk.js", "headers": []},
                        "response": {
                            "status": 200,
                            "statusText": "OK",
                            "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                            "content": {"size": 80000, "mimeType": "application/javascript"},
                            "_transferSize": 80000,
                        },
                        "timings": {"wait": 90},
                    },
                ],
            }
        }
        report = analyze_har_data(har)
        self.assertIn("HS009", {f.rule_id for f in report.findings})
        self.assertGreater(report.summary.third_party_bytes_pct, 90.0)


class DifferAndExporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.base_rep = analyze_har_data(
            load_har_json(EXAMPLES_DIR / "checkout_baseline_v1.har"),
            source_file="checkout_baseline_v1.har",
        )
        cls.cand_rep = analyze_har_data(
            load_har_json(EXAMPLES_DIR / "checkout_regression_v2.har"),
            source_file="checkout_regression_v2.har",
        )

    def test_release_diff_detects_regressions_and_new_third_party(self) -> None:
        diff = diff_reports(self.base_rep, self.cand_rep)
        self.assertEqual(diff.verdict, "FAIL")
        self.assertLess(diff.score_delta, -30)
        self.assertGreater(diff.p95_delta_ms, 500.0)
        self.assertGreater(len(diff.regressions), 2)
        self.assertIn("cdn.adpulse-tracker.example", diff.new_third_party_hosts)

        diff_html = render_diff_html(diff)
        self.assertIn("HARScope Release Diff", diff_html)
        self.assertIn("GATE: FAIL", diff_html)
        diff_md = export_diff_markdown(diff)
        self.assertIn("Regressions Detected", diff_md)

    def test_openapi_curl_unittest_sarif_svg_html_exports(self) -> None:
        spec = export_openapi(self.base_rep)
        self.assertEqual(spec["openapi"], "3.1.0")
        self.assertIn("/api/v1/cart/{id}", spec["paths"])
        self.assertIn("/api/v1/checkout/{id}", spec["paths"])
        self.assertIn("requestBody", spec["paths"]["/api/v1/checkout/{id}"]["post"])

        curl_sh = export_curl_script(self.cand_rep)
        self.assertIn("#!/usr/bin/env sh", curl_sh)
        self.assertNotIn("synthetic_demo_sig", curl_sh)

        test_py = export_unittest_suite(self.base_rep)
        compile(test_py, "generated_api_tests.py", "exec")
        self.assertIn("class GeneratedApiContractTests", test_py)

        sarif = export_sarif(self.cand_rep)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 10)

        md = export_markdown_report(self.cand_rep)
        self.assertIn("HS003", md)

        score_svg = render_scorecard_svg(self.cand_rep)
        self.assertTrue(score_svg.strip().startswith("<svg"))
        self.assertIn("HARSCOPE DIAGNOSTIC SCORECARD", score_svg)

        wf_svg = render_waterfall_svg(self.cand_rep)
        self.assertTrue(wf_svg.strip().startswith("<svg"))
        self.assertIn("HARSCOPE NETWORK WATERFALL", wf_svg)

        studio_html = render_inspect_html(self.cand_rep)
        self.assertIn("<!DOCTYPE html>", studio_html)
        self.assertNotIn("https://fonts.googleapis.com", studio_html)
        self.assertNotIn("cdn.jsdelivr.net", studio_html)


class CliEndToEndTests(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "harscope.py"), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_inspect_gate_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_out = Path(tmp) / "studio.html"
            res_pass = self._run_cli(
                "inspect",
                str(EXAMPLES_DIR / "checkout_baseline_v1.har"),
                "--html",
                str(html_out),
                "--fail-on-gate",
            )
            self.assertEqual(res_pass.returncode, 0, res_pass.stderr)
            self.assertTrue(html_out.exists())
            parsed = json.loads(res_pass.stdout)
            self.assertEqual(parsed["summary"]["verdict"], "PASS")

            res_fail = self._run_cli(
                "inspect",
                str(EXAMPLES_DIR / "checkout_regression_v2.har"),
                "--fail-on-gate",
            )
            self.assertEqual(res_fail.returncode, 2)

    def test_cli_sanitize_diff_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            clean_har = tmp_p / "clean.har"
            res_san = self._run_cli("sanitize", str(EXAMPLES_DIR / "checkout_regression_v2.har"), "-o", str(clean_har))
            self.assertEqual(res_san.returncode, 0, res_san.stderr)
            self.assertTrue(clean_har.exists())

            diff_html = tmp_p / "diff.html"
            res_diff = self._run_cli(
                "diff",
                str(EXAMPLES_DIR / "checkout_baseline_v1.har"),
                str(EXAMPLES_DIR / "checkout_regression_v2.har"),
                "--html",
                str(diff_html),
                "--fail-on-regression",
            )
            self.assertEqual(res_diff.returncode, 2)
            self.assertTrue(diff_html.exists())

            export_dir = tmp_p / "exports"
            res_exp = self._run_cli(
                "export",
                str(EXAMPLES_DIR / "checkout_regression_v2.har"),
                "-o",
                str(export_dir),
                "--formats",
                "all",
            )
            self.assertEqual(res_exp.returncode, 0, res_exp.stderr)
            exp_data = json.loads(res_exp.stdout)
            for key in ("openapi", "curl", "tests", "sarif", "markdown", "html", "scorecard_svg", "waterfall_svg", "sanitized_har"):
                self.assertIn(key, exp_data["outputs"])
                self.assertTrue(Path(exp_data["outputs"][key]).exists())

            # Execute the generated offline unittest file against the real capture HAR!
            gen_test = subprocess.run(
                [sys.executable, exp_data["outputs"]["tests"], "--har", str(EXAMPLES_DIR / "checkout_regression_v2.har")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen_test.returncode, 0, gen_test.stderr)


class RepositoryHygieneTests(unittest.TestCase):
    def test_zero_emojis_and_zero_local_machine_paths(self) -> None:
        text_exts = {".py", ".md", ".txt", ".toml", ".ps1", ".sh", ".json"}
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if any(part in {".git", "__pycache__", "docs", "tmp_out"} for part in path.parts):
                continue
            if path.suffix.lower() not in text_exts and path.name not in {"LICENSE", "NOTICE"}:
                continue
            if path.name == "test_harscope.py":
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            self.assertIsNone(EMOJI_RE.search(content), f"Emoji found in {path}")
            self.assertNotIn("C:\\Users\\", content, f"Hardcoded Windows user path in {path}")
            self.assertNotIn("/Users/", content, f"Hardcoded macOS user path in {path}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
