"""SiteWatch check core: stdlib only, no network beyond the target URL.

For each public URL: HTTP status, response time, page title, SHA-256 of the
body, presence of key security headers, and TLS certificate days remaining
(https only). Optional expected title/hash turn the row into a change alert.
Only check pages you own or manage; never send passwords or private URLs.
"""
import hashlib
import re
import socket
import ssl
import time
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
MAX_BODY = 2_000_000


def cert_days_remaining(hostname, port=443, timeout=10):
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
            cert = tls.getpeercert()
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    expires = expires.replace(tzinfo=timezone.utc)
    return (expires - datetime.now(timezone.utc)).days


def check_url(url, timeout=15, expected_title=None, expected_sha256=None):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return {"url": url, "ok": False, "error": "invalid_url"}
    started = time.monotonic()
    req = urllib.request.Request(url, headers={"User-Agent": "SiteWatch-Actor/1.0"})
    try:
        for attempt in (1, 2):
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                try:
                    body = resp.read(MAX_BODY)
                except Exception as e:  # IncompleteRead: retry once, then partial
                    body = getattr(e, "partial", b"") or b""
                    if not body and attempt == 1:
                        continue
                    if not body:
                        raise
                status = resp.status
                headers = {k.lower(): v for k, v in resp.headers.items()}
                final_url = resp.geturl()
                break
    except urllib.error.HTTPError as e:
        body = e.read(MAX_BODY)
        status = e.code
        headers = {k.lower(): v for k, v in e.headers.items()}
        final_url = e.geturl()
    except Exception as e:  # DNS, TLS, timeout, refused: report, never crash the batch
        return {"url": url, "ok": False, "error": f"{type(e).__name__}: {e}"}
    elapsed_ms = round((time.monotonic() - started) * 1000)
    match = TITLE_RE.search(body)
    title = match.group(1).decode("utf-8", "replace").strip() if match else None
    digest = hashlib.sha256(body).hexdigest()
    row = {
        "url": url,
        "finalUrl": final_url,
        "ok": 200 <= status < 400,
        "status": status,
        "responseMs": elapsed_ms,
        "title": title,
        "sha256": digest,
        "securityHeaders": {h: (h in headers) for h in SECURITY_HEADERS},
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }
    if parsed.scheme == "https":
        try:
            row["certDaysRemaining"] = cert_days_remaining(
                parsed.hostname, parsed.port or 443, timeout=min(timeout, 10)
            )
        except Exception as e:
            row["certError"] = f"{type(e).__name__}: {e}"
    alerts = []
    if not row["ok"]:
        alerts.append(f"http_{status}")
    if expected_title is not None and title != expected_title:
        alerts.append("title_changed")
    if expected_sha256 is not None and digest != expected_sha256:
        alerts.append("content_changed")
    if row.get("certDaysRemaining") is not None and row["certDaysRemaining"] < 14:
        alerts.append("cert_expiring_soon")
    row["alerts"] = alerts
    return row


def run_checks(urls, timeout=15, expected=None):
    expected = expected or {}
    rows = []
    for url in urls[:50]:
        exp = expected.get(url, {})
        rows.append(
            check_url(
                url,
                timeout=timeout,
                expected_title=exp.get("title"),
                expected_sha256=exp.get("sha256"),
            )
        )
    return rows
