"""SiteWatch check core: stdlib only, public URLs only.

For each public URL: HTTP status, response time, page title, SHA-256 of the
body, presence of key security headers, and TLS certificate days remaining
(https only). Optional expected title/hash turn the row into a change alert.

SSRF guard: the hostname is resolved first and *every* resolved address must
be a globally routable IP (no loopback/private/link-local/metadata/reserved).
The TCP connection is then pinned to a validated address, so DNS rebinding
between validation and connect cannot swap in a private target. Redirects
are followed manually (max 5) and each hop goes through the same guard.
Only check pages you own or manage; never send passwords or private URLs.
"""
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
]
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
MAX_BODY = 2_000_000
MAX_REDIRECTS = 5
REDIRECT_STATUSES = (301, 302, 303, 307, 308)


class BlockedURLError(ValueError):
    """URL rejected before any fetch: invalid or non-public target."""


def is_public_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # is_global is False for loopback, private, link-local (incl. cloud
    # metadata 169.254.169.254), CGNAT, multicast, reserved, unspecified.
    return ip.is_global


def resolve_public_ips(hostname, port):
    """Resolve hostname; raise BlockedURLError unless every address is public."""
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not is_public_ip(hostname):
            raise BlockedURLError(f"non-public IP: {hostname}")
        return [hostname]
    try:
        infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise BlockedURLError(f"dns_failed: {e}") from e
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise BlockedURLError("dns_failed: no addresses")
    for ip in ips:
        if not is_public_ip(ip):
            raise BlockedURLError(f"non-public IP for {hostname}: {ip}")
    return ips


def validate_public_url(url):
    """Parse + SSRF-validate a URL. Returns (parsed, port, [public IPs])."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise BlockedURLError("invalid_url")
    if parsed.username or parsed.password:
        raise BlockedURLError("invalid_url: credentials in URL not allowed")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise BlockedURLError("invalid_url: bad port") from None
    ips = resolve_public_ips(parsed.hostname, port)
    return parsed, port, ips


def _cert_days(cert):
    expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    expires = expires.replace(tzinfo=timezone.utc)
    return (expires - datetime.now(timezone.utc)).days


def _fetch_once(url, timeout):
    """One HTTP request to a validated public IP. Returns dict with status,
    headers (lowercased), body, certDaysRemaining (https) or None."""
    parsed, port, ips = validate_public_url(url)
    last_err = None
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        cert_days = None
        try:
            sock.connect((ip, port))
            if parsed.scheme == "https":
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(sock, server_hostname=parsed.hostname)
                cert_days = _cert_days(sock.getpeercert())
            host_header = parsed.hostname
            if ":" in host_header and not host_header.startswith("["):
                host_header = f"[{host_header}]"
            if parsed.port:
                host_header = f"{host_header}:{parsed.port}"
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            conn = http.client.HTTPConnection(parsed.hostname, port, timeout=timeout)
            conn.sock = sock
            conn.request("GET", path, headers={
                "Host": host_header,
                "User-Agent": "SiteWatch-Actor/1.1",
                "Accept-Encoding": "identity",
                "Connection": "close",
            })
            resp = conn.getresponse()
            try:
                body = resp.read(MAX_BODY)
            except http.client.IncompleteRead as e:
                body = e.partial or b""
                if not body:
                    raise
            return {
                "status": resp.status,
                "headers": {k.lower(): v for k, v in resp.getheaders()},
                "body": body,
                "certDaysRemaining": cert_days,
            }
        except BlockedURLError:
            raise
        except Exception as e:  # try next validated IP, else report
            last_err = e
            try:
                sock.close()
            except Exception:
                pass
    raise last_err


def _fetch_following_redirects(url, timeout):
    """Follow redirects manually; every hop re-validated by _fetch_once."""
    current = url
    for hop in range(MAX_REDIRECTS + 1):
        result = _fetch_once(current, timeout)
        location = result["headers"].get("location")
        if result["status"] in REDIRECT_STATUSES and location:
            if hop == MAX_REDIRECTS:
                raise ValueError("too_many_redirects")
            current = urljoin(current, location)
            continue
        result["finalUrl"] = current
        return result
    raise ValueError("too_many_redirects")


def _error_row(url, error):
    return {"url": url, "ok": False, "billable": False, "error": error,
            "alerts": [], "checkedAt": datetime.now(timezone.utc).isoformat()}


def check_url(url, timeout=15, expected_title=None, expected_sha256=None):
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return _error_row(url, "invalid_url")
    started = time.monotonic()
    try:
        result = _fetch_following_redirects(url, timeout)
    except BlockedURLError as e:
        # Invalid / private / metadata target: never fetched, never charged.
        return _error_row(url, f"blocked_url: {e}")
    except Exception as e:  # DNS, TLS, timeout, refused: no fetch, no charge.
        return _error_row(url, f"{type(e).__name__}: {e}")
    elapsed_ms = round((time.monotonic() - started) * 1000)
    body = result["body"]
    status = result["status"]
    headers = result["headers"]
    match = TITLE_RE.search(body)
    title = match.group(1).decode("utf-8", "replace").strip() if match else None
    digest = hashlib.sha256(body).hexdigest()
    row = {
        "url": url,
        "finalUrl": result["finalUrl"],
        "ok": 200 <= status < 400,
        # An HTTP response was actually received (any status): billable.
        "billable": True,
        "status": status,
        "responseMs": elapsed_ms,
        "title": title,
        "sha256": digest,
        "securityHeaders": {h: (h in headers) for h in SECURITY_HEADERS},
        "checkedAt": datetime.now(timezone.utc).isoformat(),
    }
    if result.get("certDaysRemaining") is not None:
        row["certDaysRemaining"] = result["certDaysRemaining"]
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
