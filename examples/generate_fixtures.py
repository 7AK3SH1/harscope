#!/usr/bin/env python3
"""Generate realistic, strictly synthetic HAR 1.2 fixtures for HARScope demos and tests."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any


def _iso(base: datetime, offset_ms: float) -> str:
    dt = base + timedelta(milliseconds=offset_ms)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _make_entry(
    base_dt: datetime,
    offset_ms: float,
    method: str,
    url: str,
    status: int,
    status_text: str,
    mime: str,
    *,
    dns: float = 0.0,
    connect: float = 0.0,
    ssl: float = 0.0,
    send: float = 2.0,
    wait: float = 45.0,
    receive: float = 12.0,
    body_size: int = 2048,
    transfer_size: int | None = None,
    req_headers: list[dict[str, str]] | None = None,
    resp_headers: list[dict[str, str]] | None = None,
    post_text: str = "",
    resp_text: str = "",
    redirect_url: str = "",
) -> dict[str, Any]:
    total = dns + connect + send + wait + receive
    xfer = transfer_size if transfer_size is not None else body_size + 320
    req_obj: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/2.0",
        "cookies": [],
        "headers": req_headers or [{"name": "Accept", "value": mime}],
        "queryString": [],
        "headersSize": 280,
        "bodySize": len(post_text.encode("utf-8")) if post_text else 0,
    }
    if post_text:
        req_obj["postData"] = {"mimeType": "application/json", "text": post_text}

    return {
        "startedDateTime": _iso(base_dt, offset_ms),
        "time": round(total, 2),
        "request": req_obj,
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": "HTTP/2.0",
            "cookies": [],
            "headers": resp_headers or [],
            "content": {
                "size": body_size,
                "mimeType": mime,
                "text": resp_text,
            },
            "redirectURL": redirect_url,
            "headersSize": 320,
            "bodySize": max(0, xfer - 320),
            "_transferSize": xfer,
        },
        "cache": {},
        "timings": {
            "blocked": 1.0,
            "dns": dns,
            "connect": connect,
            "ssl": ssl,
            "send": send,
            "wait": wait,
            "receive": receive,
        },
    }


def _secure_headers(
    content_type: str,
    *,
    encoding: str = "br",
    cache_control: str = "no-cache",
    include_csp: bool = False,
) -> list[dict[str, str]]:
    hdrs = [
        {"name": "Content-Type", "value": content_type},
        {"name": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains"},
        {"name": "X-Content-Type-Options", "value": "nosniff"},
        {"name": "Cache-Control", "value": cache_control},
    ]
    if encoding:
        hdrs.append({"name": "Content-Encoding", "value": encoding})
    if include_csp:
        hdrs.append({"name": "Content-Security-Policy", "value": "default-src 'self'"})
    return hdrs


def build_baseline_v1() -> dict[str, Any]:
    """Healthy v1.8 SaaS checkout capture (PASS verdict, fast p95, compressed, hardened)."""
    base = datetime(2026, 11, 15, 14, 20, 0, tzinfo=timezone.utc)
    entries: list[dict[str, Any]] = [
        _make_entry(
            base, 0, "GET", "https://shop.northstar.example/checkout", 200, "OK", "text/html",
            dns=14, connect=28, ssl=18, wait=68, receive=18, body_size=24500, transfer_size=8400,
            resp_headers=_secure_headers("text/html; charset=utf-8", include_csp=True) + [
                {"name": "Set-Cookie", "value": "ns_session=demo_sess_clean_001; Path=/; HttpOnly; Secure; SameSite=Lax"}
            ],
            resp_text="<!doctype html><html><title>Northstar Checkout</title></html>",
        ),
        _make_entry(
            base, 95, "GET", "https://shop.northstar.example/assets/app.84f2c1.js", 200, "OK", "application/javascript",
            wait=24, receive=32, body_size=142000, transfer_size=41200,
            resp_headers=_secure_headers("application/javascript", cache_control="public, max-age=31536000, immutable"),
        ),
        _make_entry(
            base, 102, "GET", "https://shop.northstar.example/assets/checkout.31a9e0.css", 200, "OK", "text/css",
            wait=18, receive=14, body_size=36000, transfer_size=8900,
            resp_headers=_secure_headers("text/css", cache_control="public, max-age=31536000, immutable"),
        ),
        _make_entry(
            base, 110, "GET", "https://shop.northstar.example/assets/inter-var.woff2", 200, "OK", "font/woff2",
            wait=15, receive=22, body_size=48000, transfer_size=48320,
            resp_headers=_secure_headers("font/woff2", encoding="", cache_control="public, max-age=31536000, immutable"),
        ),
        _make_entry(
            base, 130, "GET", "https://shop.northstar.example/assets/hero-checkout.webp", 200, "OK", "image/webp",
            wait=21, receive=34, body_size=92000, transfer_size=92320,
            resp_headers=_secure_headers("image/webp", encoding="", cache_control="public, max-age=31536000, immutable"),
        ),
        _make_entry(
            base, 175, "GET", "https://api.northstar.example/api/v1/session", 200, "OK", "application/json",
            dns=10, connect=22, ssl=14, wait=52, receive=8, body_size=1840, transfer_size=980,
            req_headers=[
                {"name": "Accept", "value": "application/json"},
                {"name": "Authorization", "value": "Bearer demo_synthetic_bearer_token_v1"},
            ],
            resp_headers=_secure_headers("application/json", cache_control="private, no-cache"),
            resp_text=json.dumps({"user_id": "usr_8412", "currency": "USD", "tier": "pro"}),
        ),
        _make_entry(
            base, 195, "GET", "https://api.northstar.example/api/v1/cart/ord_99104", 200, "OK", "application/json",
            wait=78, receive=11, body_size=6400, transfer_size=2400,
            req_headers=[{"name": "Authorization", "value": "Bearer demo_synthetic_bearer_token_v1"}],
            resp_headers=_secure_headers("application/json"),
            resp_text=json.dumps({"cart_id": "ord_99104", "items": [{"sku": "sku_101", "qty": 2}], "subtotal_cents": 12900}),
        ),
        _make_entry(
            base, 210, "GET", "https://api.northstar.example/api/v1/inventory/batch?skus=101,102,103", 200, "OK", "application/json",
            wait=64, receive=10, body_size=4200, transfer_size=1650,
            resp_headers=_secure_headers("application/json"),
            resp_text=json.dumps({"available": True, "warehouse": "us-east-1", "counts": {"101": 14, "102": 9}}),
        ),
        _make_entry(
            base, 240, "GET", "https://api.northstar.example/api/v1/shipping/quotes?country=US&zip=10001", 200, "OK", "application/json",
            wait=95, receive=9, body_size=2900, transfer_size=1320,
            resp_headers=_secure_headers("application/json"),
            resp_text=json.dumps({"options": [{"carrier": "UPS", "cents": 900, "eta_days": 2}]}),
        ),
        _make_entry(
            base, 310, "GET", "https://api.northstar.example/api/v1/tax/estimate?country=US&state=NY", 200, "OK", "application/json",
            wait=72, receive=7, body_size=1120, transfer_size=780,
            resp_headers=_secure_headers("application/json"),
            resp_text=json.dumps({"tax_rate": 0.08875, "tax_cents": 1145}),
        ),
        _make_entry(
            base, 420, "POST", "https://api.northstar.example/api/v1/checkout/ord_99104", 200, "OK", "application/json",
            wait=185, receive=14, body_size=3100, transfer_size=1480,
            req_headers=[
                {"name": "Content-Type", "value": "application/json"},
                {"name": "Authorization", "value": "Bearer demo_synthetic_bearer_token_v1"},
            ],
            resp_headers=_secure_headers("application/json"),
            post_text=json.dumps({"cart_id": "ord_99104", "shipping_method": "ground", "coupon": None}),
            resp_text=json.dumps({"order_id": "ord_99104", "status": "confirmed", "total_cents": 14945}),
        ),
        _make_entry(
            base, 640, "POST", "https://telemetry.vendor-metrics.example/v1/event", 202, "Accepted", "application/json",
            dns=12, connect=24, ssl=16, wait=48, receive=6, body_size=120, transfer_size=420,
            resp_headers=[{"name": "Content-Type", "value": "application/json"}],
            post_text=json.dumps({"event": "checkout_complete", "duration_ms": 620}),
            resp_text=json.dumps({"accepted": True}),
        ),
    ]
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "Chrome DevTools", "version": "131.0"},
            "pages": [{"startedDateTime": _iso(base, 0), "id": "page_1", "title": "Northstar Checkout v1.8"}],
            "entries": entries,
        }
    }


def build_regression_v2() -> dict[str, Any]:
    """Degraded v1.9 post-deploy capture with N+1 storm, slow TTFB, bloat, 502 error, and leaks."""
    base = datetime(2026, 11, 22, 16, 45, 0, tzinfo=timezone.utc)
    hdr_b64 = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode("ascii").rstrip("=")
    pay_b64 = base64.urlsafe_b64encode(b'{"sub":"demo_user_94","role":"buyer"}').decode("ascii").rstrip("=")
    fake_jwt = f"{hdr_b64}.{pay_b64}.synthetic_demo_sig"

    entries: list[dict[str, Any]] = [
        # 2-hop redirect chain (HS007)
        _make_entry(
            base, 0, "GET", "https://northstar.example/checkout", 301, "Moved Permanently", "text/plain",
            dns=18, connect=30, ssl=20, wait=55, receive=4, body_size=0, transfer_size=340,
            redirect_url="https://www.northstar.example/checkout",
            resp_headers=[{"name": "Location", "value": "https://www.northstar.example/checkout"}],
        ),
        _make_entry(
            base, 128, "GET", "https://www.northstar.example/checkout", 302, "Found", "text/plain",
            dns=12, connect=24, ssl=15, wait=48, receive=4, body_size=0, transfer_size=350,
            redirect_url="https://shop.northstar.example/checkout",
            resp_headers=[{"name": "Location", "value": "https://shop.northstar.example/checkout"}],
        ),
        # Document missing HSTS & CSP (HS015) + insecure Set-Cookie (HS016)
        _make_entry(
            base, 232, "GET", "https://shop.northstar.example/checkout", 200, "OK", "text/html",
            dns=14, connect=28, ssl=18, wait=145, receive=34, body_size=38400, transfer_size=38720,
            resp_headers=[
                {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                {"name": "Set-Cookie", "value": "ns_session=demo_sess_insecure_772; Path=/"},
            ],
            resp_text="<!doctype html><html><title>Northstar Checkout v1.9</title></html>",
        ),
        # Uncompressed oversized JS bundle missing Cache-Control (HS004, HS005, HS006)
        _make_entry(
            base, 420, "GET", "https://shop.northstar.example/assets/checkout-vendor.js", 200, "OK", "application/javascript",
            wait=82, receive=210, body_size=468000, transfer_size=468320,
            resp_headers=[{"name": "Content-Type", "value": "application/javascript"}],
        ),
        _make_entry(
            base, 435, "GET", "https://shop.northstar.example/assets/checkout.css", 200, "OK", "text/css",
            wait=28, receive=22, body_size=48200, transfer_size=48520,
            resp_headers=[{"name": "Content-Type", "value": "text/css"}],
        ),
        # 404 stale asset (HS011)
        _make_entry(
            base, 448, "GET", "https://shop.northstar.example/assets/promo-badge-legacy.png", 404, "Not Found", "text/html",
            wait=62, receive=6, body_size=512, transfer_size=832,
            resp_headers=[{"name": "Content-Type", "value": "text/html"}],
        ),
        # Oversized unoptimized hero PNG (HS005, HS006)
        _make_entry(
            base, 460, "GET", "https://shop.northstar.example/assets/hero-banner-raw.png", 200, "OK", "image/png",
            wait=35, receive=285, body_size=742000, transfer_size=742320,
            resp_headers=[
                {"name": "Content-Type", "value": "image/png"},
                {"name": "Cache-Control", "value": "no-store"},
            ],
        ),
        # Query-string API key leak (HS013) + JWT in Authorization
        _make_entry(
            base, 540, "GET", "https://api.northstar.example/api/v1/session?api_key=demo_synthetic_key_44821", 200, "OK", "application/json",
            dns=11, connect=22, ssl=16, wait=95, receive=12, body_size=2400, transfer_size=2720,
            req_headers=[
                {"name": "Accept", "value": "application/json"},
                {"name": "Authorization", "value": f"Bearer {fake_jwt}"},
                {"name": "Cookie", "value": "ns_session=demo_sess_insecure_772"},
            ],
            resp_headers=[{"name": "Content-Type", "value": "application/json"}],
            resp_text=json.dumps({"user_id": "usr_8412", "email": "alex.rivera@example.test", "currency": "USD"}),
        ),
        # Cart fetch with uncompressed JSON
        _make_entry(
            base, 610, "GET", "https://api.northstar.example/api/v1/cart/ord_99812", 200, "OK", "application/json",
            wait=195, receive=24, body_size=18500, transfer_size=18820,
            req_headers=[{"name": "Authorization", "value": f"Bearer {fake_jwt}"}],
            resp_headers=[{"name": "Content-Type", "value": "application/json"}],
            resp_text=json.dumps({"cart_id": "ord_99812", "items_count": 8, "subtotal_cents": 24800}),
        ),
    ]

    # N+1 Inventory burst: 8 separate per-item calls within 480ms (HS003)
    for i in range(8):
        sku_num = 1001 + i
        entries.append(
            _make_entry(
                base,
                760 + i * 58,
                "GET",
                f"https://api.northstar.example/api/v1/inventory/{sku_num}",
                200,
                "OK",
                "application/json",
                wait=135 + (i % 3) * 28,
                receive=9,
                body_size=1480,
                transfer_size=1800,
                req_headers=[{"name": "Authorization", "value": f"Bearer {fake_jwt}"}],
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                resp_text=json.dumps({"sku_id": sku_num, "in_stock": True, "qty": 6 + i}),
            )
        )

    # Excessive CORS preflights (HS008)
    for idx, route in enumerate(("/api/v1/shipping/quotes", "/api/v1/tax/estimate", "/api/v1/checkout/ord_99812")):
        entries.append(
            _make_entry(
                base,
                1180 + idx * 90,
                "OPTIONS",
                f"https://api.northstar.example{route}",
                204,
                "No Content",
                "text/plain",
                wait=54,
                receive=2,
                body_size=0,
                transfer_size=260,
                resp_headers=[{"name": "Access-Control-Allow-Origin", "value": "https://shop.northstar.example"}],
            )
        )

    entries.extend(
        [
            # Regressed shipping quotes
            _make_entry(
                base, 1245, "GET", "https://api.northstar.example/api/v1/shipping/quotes?country=US&zip=10001", 200, "OK", "application/json",
                wait=920, receive=18, body_size=3400, transfer_size=3720,
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                resp_text=json.dumps({"options": [{"carrier": "UPS", "cents": 900, "eta_days": 2}]}),
            ),
            # Regressed tax estimate
            _make_entry(
                base, 1340, "GET", "https://api.northstar.example/api/v1/tax/estimate?country=US&state=NY", 200, "OK", "application/json",
                wait=320, receive=10, body_size=1320, transfer_size=1640,
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                resp_text=json.dumps({"tax_rate": 0.08875, "tax_cents": 2201}),
            ),
            # 502 server error on payment webhook relay (HS010)
            _make_entry(
                base, 1520, "POST", "https://api.northstar.example/api/v1/payments/authorize", 502, "Bad Gateway", "application/json",
                wait=1180, receive=8, body_size=420, transfer_size=740,
                req_headers=[
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Authorization", "value": f"Bearer {fake_jwt}"},
                ],
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                post_text=json.dumps({"cart_id": "ord_99812", "amount_cents": 27001, "currency": "USD"}),
                resp_text=json.dumps({"error": "upstream_gateway_timeout", "retryable": True}),
            ),
            # Critical Slow TTFB on Checkout POST (HS001, HS002)
            _make_entry(
                base, 1840, "POST", "https://api.northstar.example/api/v1/checkout/ord_99812", 200, "OK", "application/json",
                wait=1580, receive=22, body_size=4800, transfer_size=5120,
                req_headers=[
                    {"name": "Content-Type", "value": "application/json"},
                    {"name": "Authorization", "value": f"Bearer {fake_jwt}"},
                ],
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                post_text=json.dumps({"cart_id": "ord_99812", "shipping_method": "express", "customer_email": "alex.rivera@example.test"}),
                resp_text=json.dumps({"order_id": "ord_99812", "status": "confirmed", "total_cents": 27001}),
            ),
            # Newly added heavy 3rd-party marketing SDK + pixel (HS009, HS014)
            _make_entry(
                base, 510, "GET", "https://cdn.adpulse-tracker.example/sdk/bundle.full.js", 200, "OK", "application/javascript",
                dns=26, connect=44, ssl=32, wait=120, receive=245, body_size=395000, transfer_size=395320,
                resp_headers=[{"name": "Content-Type", "value": "application/javascript"}],
            ),
            _make_entry(
                base, 980, "GET", "http://pixel.legacy-affiliates.example/track?event=checkout", 200, "OK", "image/gif",
                dns=19, connect=28, ssl=0, wait=75, receive=5, body_size=43, transfer_size=363,
                resp_headers=[{"name": "Content-Type", "value": "image/gif"}],
            ),
            _make_entry(
                base, 1460, "POST", "https://telemetry.vendor-metrics.example/v1/event", 202, "Accepted", "application/json",
                wait=52, receive=6, body_size=120, transfer_size=420,
                resp_headers=[{"name": "Content-Type", "value": "application/json"}],
                post_text=json.dumps({"event": "checkout_retry", "duration_ms": 3440}),
                resp_text=json.dumps({"accepted": True}),
            ),
        ]
    )

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "Chrome DevTools", "version": "131.0"},
            "pages": [{"startedDateTime": _iso(base, 0), "id": "page_1", "title": "Northstar Checkout v1.9"}],
            "entries": entries,
        }
    }


def main() -> None:
    out_dir = Path(__file__).resolve().parent
    (out_dir / "checkout_baseline_v1.har").write_text(
        json.dumps(build_baseline_v1(), indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "checkout_regression_v2.har").write_text(
        json.dumps(build_regression_v2(), indent=2) + "\n", encoding="utf-8"
    )
    print(f"Generated baseline and regression HAR fixtures in {out_dir}")


if __name__ == "__main__":
    main()
