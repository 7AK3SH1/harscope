"""Hardened offline HAR 1.2 parser with URL template normalization."""

from __future__ import annotations

import base64
from collections import Counter
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import parse_qsl, urlparse

from models import HarEntry, TimingBreakdown

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
_INT_ID_RE = re.compile(r"^\d{2,}$")
_SLUG_ID_RE = re.compile(r"^(?:usr|ord|inv|sku|item|tx|pay|evt|req|doc|prod|acct|cust)_[A-Za-z0-9]{4,}$", re.IGNORECASE)
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_STATIC_EXTS = {
    ".js": "script",
    ".mjs": "script",
    ".css": "stylesheet",
    ".png": "image",
    ".jpg": "image",
    ".jpeg": "image",
    ".gif": "image",
    ".webp": "image",
    ".avif": "image",
    ".svg": "image",
    ".ico": "image",
    ".woff": "font",
    ".woff2": "font",
    ".ttf": "font",
    ".otf": "font",
    ".mp4": "media",
    ".webm": "media",
    ".mp3": "media",
    ".wasm": "wasm",
}


def normalize_route_path(path: str) -> str:
    """Collapse dynamic path segments (UUIDs, numeric IDs, prefixed IDs, hashes) into templates."""
    if not path or path == "/":
        return "/"
    segments = path.split("/")
    normalized: list[str] = []
    for seg in segments:
        if not seg:
            normalized.append("")
            continue
        if _UUID_RE.match(seg):
            normalized.append("{uuid}")
        elif _INT_ID_RE.match(seg):
            normalized.append("{id}")
        elif _SLUG_ID_RE.match(seg):
            normalized.append("{id}")
        elif _HEX_ID_RE.match(seg):
            normalized.append("{hash}")
        elif _ISO_DATE_RE.match(seg):
            normalized.append("{date}")
        else:
            normalized.append(seg)
    result = "/".join(normalized)
    return result if result.startswith("/") else "/" + result


def _parse_timestamp_ms(iso_str: str) -> float | None:
    if not iso_str:
        return None
    cleaned = iso_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000.0
    except ValueError:
        return None


def _clamp_ms(val: Any) -> float:
    try:
        num = float(val)
    except (TypeError, ValueError):
        return 0.0
    return num if num > 0.0 else 0.0


def _collect_headers(raw_headers: Any) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    if not isinstance(raw_headers, list):
        return result
    for item in raw_headers:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "")).strip()
        if not name:
            continue
        key = name.lower()
        value = str(item.get("value", ""))
        result.setdefault(key, []).append(value)
    return result


def _first_header(headers: dict[str, list[str]], key: str) -> str:
    values = headers.get(key.lower(), [])
    return values[0] if values else ""


def _classify_resource_type(mime: str, path: str, method: str, status: int) -> str:
    mime_l = (mime or "").split(";")[0].strip().lower()
    if method == "OPTIONS":
        return "preflight"
    if "html" in mime_l:
        return "document"
    if "json" in mime_l or "graphql" in mime_l or "xml" in mime_l:
        return "api"
    if "javascript" in mime_l or "ecmascript" in mime_l:
        return "script"
    if "css" in mime_l:
        return "stylesheet"
    if mime_l.startswith("image/"):
        return "image"
    if mime_l.startswith("font/") or "woff" in mime_l or "truetype" in mime_l:
        return "font"
    if mime_l.startswith("video/") or mime_l.startswith("audio/"):
        return "media"
    if "wasm" in mime_l:
        return "wasm"

    lower_path = path.lower()
    for ext, rtype in _STATIC_EXTS.items():
        if lower_path.endswith(ext):
            return rtype
    if "/api/" in lower_path or "/graphql" in lower_path or "/v1/" in lower_path or "/v2/" in lower_path:
        return "api"
    if status in (204, 304):
        return "api"
    return "other"


def _root_domain(host: str) -> str:
    clean = host.split(":")[0].lower().strip(".")
    if not clean or clean in ("localhost", "127.0.0.1", "::1"):
        return clean
    parts = clean.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return clean


def _decode_text_sample(content: dict[str, Any], max_chars: int = 8192) -> str:
    text = content.get("text")
    if not isinstance(text, str) or not text:
        return ""
    encoding = str(content.get("encoding", "")).lower()
    if encoding == "base64":
        try:
            raw = base64.b64decode(text[: max_chars * 2], validate=False)
            if raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
            return raw.decode("utf-8", errors="replace")[:max_chars]
        except Exception:
            return ""
    return text[:max_chars]


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        num = int(value)
        return num if num >= 0 else default
    except (TypeError, ValueError):
        return default


def load_har_json(path: str | Path) -> dict[str, Any]:
    """Load raw HAR JSON from disk with explicit validation."""
    har_path = Path(path)
    if not har_path.exists():
        raise FileNotFoundError(f"HAR file not found: {har_path}")
    raw_bytes = har_path.read_bytes()
    if raw_bytes[:2] == b"\x1f\x8b":
        raw_bytes = gzip.decompress(raw_bytes)
    try:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON in {har_path.name}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("log"), dict):
        raise ValueError(f"File {har_path.name} is missing top-level HAR 'log' object")
    if not isinstance(data["log"].get("entries"), list):
        raise ValueError(f"File {har_path.name} is missing 'log.entries' array")
    return data


def parse_har_data(data: dict[str, Any], primary_host: str | None = None) -> tuple[str, str, list[HarEntry]]:
    """Parse a validated HAR dict into (creator_name, primary_host, normalized HarEntry list)."""
    log = data.get("log", {})
    creator_obj = log.get("creator") if isinstance(log.get("creator"), dict) else {}
    creator_name = str(creator_obj.get("name", "Unknown"))
    creator_ver = str(creator_obj.get("version", "")).strip()
    creator = f"{creator_name} {creator_ver}".strip()

    raw_entries = log.get("entries", [])
    timestamps: list[float] = []
    for raw in raw_entries:
        if isinstance(raw, dict):
            ts = _parse_timestamp_ms(str(raw.get("startedDateTime", "")))
            if ts is not None:
                timestamps.append(ts)
    base_ts = min(timestamps) if timestamps else 0.0

    # Infer primary host from the first HTML document or most frequent non-CDN host
    inferred_primary = (primary_host or "").strip().lower()
    if not inferred_primary:
        host_counts: Counter[str] = Counter()
        first_doc_host = ""
        for raw in raw_entries:
            if not isinstance(raw, dict):
                continue
            req = raw.get("request", {}) if isinstance(raw.get("request"), dict) else {}
            resp = raw.get("response", {}) if isinstance(raw.get("response"), dict) else {}
            parsed = urlparse(str(req.get("url", "")))
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            host_counts[host] += 1
            content = resp.get("content", {}) if isinstance(resp.get("content"), dict) else {}
            mime = str(content.get("mimeType", "")).lower()
            if not first_doc_host and "html" in mime:
                first_doc_host = host
        inferred_primary = first_doc_host or (host_counts.most_common(1)[0][0] if host_counts else "")

    primary_root = _root_domain(inferred_primary)
    entries: list[HarEntry] = []

    for idx, raw in enumerate(raw_entries):
        if not isinstance(raw, dict):
            continue
        req = raw.get("request", {}) if isinstance(raw.get("request"), dict) else {}
        resp = raw.get("response", {}) if isinstance(raw.get("response"), dict) else {}
        content = resp.get("content", {}) if isinstance(resp.get("content"), dict) else {}
        raw_timings = raw.get("timings", {}) if isinstance(raw.get("timings"), dict) else {}

        url = str(req.get("url", ""))
        parsed = urlparse(url)
        scheme = (parsed.scheme or "https").lower()
        host = (parsed.netloc or parsed.hostname or "").lower()
        path = parsed.path or "/"
        method = str(req.get("method", "GET")).upper()

        query_params: list[tuple[str, str]] = []
        if isinstance(req.get("queryString"), list) and req.get("queryString"):
            for qp in req["queryString"]:
                if isinstance(qp, dict) and "name" in qp:
                    query_params.append((str(qp.get("name", "")), str(qp.get("value", ""))))
        elif parsed.query:
            query_params = parse_qsl(parsed.query, keep_blank_values=True)

        req_headers = _collect_headers(req.get("headers"))
        resp_headers = _collect_headers(resp.get("headers"))
        req_cookies = req.get("cookies") if isinstance(req.get("cookies"), list) else []
        resp_cookies = resp.get("cookies") if isinstance(resp.get("cookies"), list) else []

        status = _safe_int(resp.get("status"), default=0)
        status_text = str(resp.get("statusText", ""))
        http_version = str(resp.get("httpVersion", req.get("httpVersion", "HTTP/1.1")))

        mime = str(content.get("mimeType", "") or _first_header(resp_headers, "content-type"))
        resource_type = _classify_resource_type(mime, path, method, status)
        content_encoding = _first_header(resp_headers, "content-encoding").lower().strip()
        cache_control = _first_header(resp_headers, "cache-control").strip()
        redirect_url = str(resp.get("redirectURL", "") or _first_header(resp_headers, "location")).strip()

        req_body_size = _safe_int(req.get("bodySize"), default=0)
        post_data = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        post_mime = str(post_data.get("mimeType", ""))
        post_text = str(post_data.get("text", ""))[:8192]
        if req_body_size == 0 and post_text:
            req_body_size = len(post_text.encode("utf-8", errors="ignore"))

        content_size = _safe_int(content.get("size"), default=0)
        resp_body_size = _safe_int(resp.get("bodySize"), default=0)
        transfer_size = _safe_int(resp.get("_transferSize"), default=0)
        if transfer_size == 0:
            header_bytes = _safe_int(resp.get("headersSize"), default=0)
            wire_body = resp_body_size if resp_body_size > 0 else content_size
            transfer_size = header_bytes + wire_body
        uncompressed_size = max(content_size, resp_body_size)

        blocked = _clamp_ms(raw_timings.get("blocked"))
        dns = _clamp_ms(raw_timings.get("dns"))
        connect = _clamp_ms(raw_timings.get("connect"))
        ssl = _clamp_ms(raw_timings.get("ssl"))
        # In HAR 1.2, ssl is often included inside connect; normalize non-overlapping tcp portion.
        tcp_only = max(0.0, connect - ssl) if (connect > 0 and ssl > 0 and ssl <= connect) else connect
        send = _clamp_ms(raw_timings.get("send"))
        wait = _clamp_ms(raw_timings.get("wait"))
        receive = _clamp_ms(raw_timings.get("receive"))
        phase_sum = blocked + dns + tcp_only + ssl + send + wait + receive
        reported_total = _clamp_ms(raw.get("time"))
        total_ms = reported_total if reported_total >= phase_sum and reported_total > 0 else phase_sum

        started_at = str(raw.get("startedDateTime", ""))
        ts_ms = _parse_timestamp_ms(started_at)
        offset_ms = max(0.0, ts_ms - base_ts) if (ts_ms is not None and base_ts > 0.0) else 0.0

        is_third_party = bool(primary_root and host and _root_domain(host) != primary_root)
        resp_sample = _decode_text_sample(content)

        entries.append(
            HarEntry(
                index=idx,
                started_at=started_at,
                start_offset_ms=offset_ms,
                method=method,
                url=url,
                scheme=scheme,
                host=host,
                path=path,
                route_template=normalize_route_path(path),
                query_params=query_params,
                status=status,
                status_text=status_text,
                http_version=http_version,
                mime_type=mime.split(";")[0].strip().lower(),
                resource_type=resource_type,
                request_headers=req_headers,
                response_headers=resp_headers,
                request_cookies=req_cookies,
                response_cookies=resp_cookies,
                request_body_size=req_body_size,
                response_body_size=uncompressed_size,
                transfer_size=transfer_size,
                content_encoding=content_encoding,
                cache_control=cache_control,
                redirect_url=redirect_url,
                timings=TimingBreakdown(
                    blocked_ms=blocked,
                    dns_ms=dns,
                    connect_ms=tcp_only,
                    ssl_ms=ssl,
                    send_ms=send,
                    wait_ms=wait,
                    receive_ms=receive,
                    total_ms=total_ms,
                ),
                request_post_mime=post_mime,
                request_post_text=post_text,
                response_text_sample=resp_sample,
                is_third_party=is_third_party,
                server_ip=str(raw.get("serverIPAddress", "")),
                pageref=str(raw.get("pageref", "")),
            )
        )

    entries.sort(key=lambda e: (e.start_offset_ms, e.index))
    for new_idx, entry in enumerate(entries):
        entry.index = new_idx
    return creator, inferred_primary, entries
