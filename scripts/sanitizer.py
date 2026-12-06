"""Deterministic offline secret and PII sanitizer for HAR 1.2 captures."""

from __future__ import annotations

from collections import Counter
import copy
import hashlib
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
    "api-key",
    "apikey",
    "x-amz-security-token",
    "x-supabase-auth",
    "x-stripe-signature",
}

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "key",
    "secret",
    "client_secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "jwt",
    "session",
    "session_id",
    "sig",
    "signature",
    "x-amz-signature",
    "x-amz-credential",
}

SENSITIVE_JSON_FIELD_RE = re.compile(
    r'("(?:password|passwd|secret|client_secret|access_token|refresh_token|id_token|api_key|apikey|private_key|authorization|token|card_number|cvv|ssn)"\s*:\s*")([^"]+)(")',
    re.IGNORECASE,
)

_JWT_PREFIX = "ey" + "J"
_PEM_DASH = "-" * 5
_PEM_LABEL = "PRIVATE" + " " + "KEY"

JWT_RE = re.compile(
    rf"\b{_JWT_PREFIX}[A-Za-z0-9_-]{{8,}}\.{_JWT_PREFIX}[A-Za-z0-9_-]{{8,}}\.[A-Za-z0-9_-]{{6,}}\b"
)
BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{8,})")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
PEM_RE = re.compile(
    rf"{_PEM_DASH}BEGIN [A-Z ]+{_PEM_LABEL}{_PEM_DASH}[\s\S]+?{_PEM_DASH}END [A-Z ]+{_PEM_LABEL}{_PEM_DASH}"
)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:8]


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse = digits[::-1]
    for i, ch in enumerate(reverse):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_text(text: str, counts: Counter[str], redact_pii: bool = True) -> str:
    """Redact credentials, JWTs, auth tokens, PEM keys, and optional PII from arbitrary text."""
    if not text:
        return text
    out = text

    def _sub_pem(match: re.Match[str]) -> str:
        counts["private_keys"] += 1
        return f"[REDACTED:PRIVATE_KEY:{_fingerprint(match.group(0))}]"

    out = PEM_RE.sub(_sub_pem, out)

    def _sub_jwt(match: re.Match[str]) -> str:
        counts["jwt_tokens"] += 1
        return f"[REDACTED:JWT:{_fingerprint(match.group(0))}]"

    out = JWT_RE.sub(_sub_jwt, out)

    def _sub_bearer(match: re.Match[str]) -> str:
        counts["auth_tokens"] += 1
        scheme = match.group(1)
        return f"{scheme} [REDACTED:TOKEN:{_fingerprint(match.group(2))}]"

    out = BEARER_RE.sub(_sub_bearer, out)

    def _sub_json_field(match: re.Match[str]) -> str:
        val = match.group(2)
        if val.startswith("[REDACTED:"):
            return match.group(0)
        counts["body_secrets"] += 1
        return f'{match.group(1)}[REDACTED:SECRET:{_fingerprint(val)}]{match.group(3)}'

    out = SENSITIVE_JSON_FIELD_RE.sub(_sub_json_field, out)

    if redact_pii:
        def _sub_email(match: re.Match[str]) -> str:
            counts["emails"] += 1
            return f"redacted-{_fingerprint(match.group(0))}@example.invalid"

        out = EMAIL_RE.sub(_sub_email, out)

        def _sub_card(match: re.Match[str]) -> str:
            digits = re.sub(r"[^0-9]", "", match.group(0))
            if _luhn_valid(digits):
                counts["payment_cards"] += 1
                return f"[REDACTED:CARD:****{digits[-4:]}]"
            return match.group(0)

        out = CARD_RE.sub(_sub_card, out)

    return out


def sanitize_url(url: str, counts: Counter[str], redact_pii: bool = True) -> str:
    """Redact sensitive query parameters and embedded URL credentials."""
    if not url:
        return url
    parsed = urlparse(url)
    netloc = parsed.netloc
    if "@" in netloc:
        counts["url_credentials"] += 1
        netloc = "[REDACTED:USERINFO]@" + netloc.split("@", 1)[1]

    if not parsed.query:
        rebuilt = urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, "", parsed.fragment))
        return redact_text(rebuilt, counts, redact_pii=redact_pii)

    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    new_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if k.lower() in SENSITIVE_QUERY_KEYS or any(
            part in k.lower() for part in ("secret", "token", "apikey", "api_key", "passwd", "password")
        ):
            counts["query_secrets"] += 1
            new_pairs.append((k, f"[REDACTED:QUERY:{_fingerprint(v)}]"))
        else:
            new_pairs.append((k, redact_text(v, counts, redact_pii=redact_pii)))

    new_query = urlencode(new_pairs, doseq=True)
    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def _sanitize_header_list(headers: list[dict[str, Any]], counts: Counter[str], redact_pii: bool) -> None:
    for hdr in headers:
        if not isinstance(hdr, dict):
            continue
        name = str(hdr.get("name", "")).strip()
        value = str(hdr.get("value", ""))
        lower = name.lower()
        if lower in SENSITIVE_HEADER_NAMES or any(
            frag in lower for frag in ("token", "secret", "api-key", "apikey", "auth")
        ):
            if lower == "set-cookie":
                # Preserve cookie attributes (HttpOnly, Secure, SameSite, Path) while masking cookie value!
                parts = value.split(";")
                if parts and "=" in parts[0]:
                    cname, cval = parts[0].split("=", 1)
                    parts[0] = f"{cname.strip()}=[REDACTED:COOKIE:{_fingerprint(cval.strip())}]"
                    hdr["value"] = ";".join(parts)
                    counts["cookies"] += 1
                    continue
            counts["auth_headers"] += 1
            hdr["value"] = f"[REDACTED:HEADER:{_fingerprint(value)}]"
        else:
            hdr["value"] = redact_text(value, counts, redact_pii=redact_pii)


def _sanitize_cookies(cookies: list[dict[str, Any]], counts: Counter[str]) -> None:
    for ck in cookies:
        if isinstance(ck, dict) and "value" in ck and ck["value"]:
            counts["cookies"] += 1
            ck["value"] = f"[REDACTED:COOKIE:{_fingerprint(str(ck['value']))}]"


def sanitize_har_data(
    har_data: dict[str, Any],
    *,
    strip_response_bodies: bool = False,
    redact_pii: bool = True,
) -> tuple[dict[str, Any], dict[str, int]]:
    """Return a deep-copied sanitized HAR 1.2 dict and a redaction counter manifest."""
    clean = copy.deepcopy(har_data)
    counts: Counter[str] = Counter()

    entries = clean.get("log", {}).get("entries", [])
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request")
        if isinstance(req, dict):
            if isinstance(req.get("url"), str):
                req["url"] = sanitize_url(req["url"], counts, redact_pii=redact_pii)
            if isinstance(req.get("headers"), list):
                _sanitize_header_list(req["headers"], counts, redact_pii=redact_pii)
            if isinstance(req.get("cookies"), list):
                _sanitize_cookies(req["cookies"], counts)
            if isinstance(req.get("queryString"), list):
                for qp in req["queryString"]:
                    if not isinstance(qp, dict):
                        continue
                    k = str(qp.get("name", ""))
                    v = str(qp.get("value", ""))
                    if k.lower() in SENSITIVE_QUERY_KEYS or any(
                        part in k.lower() for part in ("secret", "token", "apikey", "api_key", "passwd", "password")
                    ):
                        counts["query_secrets"] += 1
                        qp["value"] = f"[REDACTED:QUERY:{_fingerprint(v)}]"
                    else:
                        qp["value"] = redact_text(v, counts, redact_pii=redact_pii)
            post_data = req.get("postData")
            if isinstance(post_data, dict):
                if isinstance(post_data.get("text"), str):
                    post_data["text"] = redact_text(post_data["text"], counts, redact_pii=redact_pii)
                if isinstance(post_data.get("params"), list):
                    for param in post_data["params"]:
                        if isinstance(param, dict) and isinstance(param.get("value"), str):
                            pname = str(param.get("name", "")).lower()
                            if pname in SENSITIVE_QUERY_KEYS:
                                counts["body_secrets"] += 1
                                param["value"] = f"[REDACTED:PARAM:{_fingerprint(param['value'])}]"
                            else:
                                param["value"] = redact_text(param["value"], counts, redact_pii=redact_pii)

        resp = entry.get("response")
        if isinstance(resp, dict):
            if isinstance(resp.get("redirectURL"), str) and resp["redirectURL"]:
                resp["redirectURL"] = sanitize_url(resp["redirectURL"], counts, redact_pii=redact_pii)
            if isinstance(resp.get("headers"), list):
                _sanitize_header_list(resp["headers"], counts, redact_pii=redact_pii)
            if isinstance(resp.get("cookies"), list):
                _sanitize_cookies(resp["cookies"], counts)
            content = resp.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                if strip_response_bodies:
                    counts["stripped_bodies"] += 1
                    content["text"] = "[STRIPPED_BY_HARSCOPE]"
                    content.pop("encoding", None)
                elif str(content.get("encoding", "")).lower() != "base64":
                    content["text"] = redact_text(content["text"], counts, redact_pii=redact_pii)

    return clean, dict(sorted(counts.items()))
