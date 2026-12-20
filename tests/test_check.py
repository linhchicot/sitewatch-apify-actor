import os
import socket
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
import check  # noqa: E402
from check import check_url, is_public_ip, run_checks  # noqa: E402
from main import should_charge  # noqa: E402


def test_invalid_url():
    row = check_url("ftp://example.com")
    assert row["ok"] is False and row["error"] == "invalid_url"
    assert row["billable"] is False and should_charge(row) is False


def test_is_public_ip():
    for ip in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
        assert is_public_ip(ip), ip
    for ip in ("127.0.0.1", "10.0.0.5", "172.16.0.1", "192.168.1.1",
               "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1",
               "fe80::1", "fd00::1", "::ffff:127.0.0.1", "not-an-ip"):
        assert not is_public_ip(ip), ip


def test_private_and_metadata_urls_blocked_unbilled():
    for url in ("http://127.0.0.1/admin", "http://10.0.0.5/",
                "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data/",
                "http://[::1]/", "https://localhost/", "http://0.0.0.0/"):
        row = check_url(url, timeout=5)
        assert row["ok"] is False and row["billable"] is False, (url, row)
        assert "blocked_url" in row["error"], (url, row)
        assert should_charge(row) is False


def test_dns_resolving_to_private_blocked():
    real = socket.getaddrinfo
    # Public name whose DNS answers with a private address (rebinding).
    socket.getaddrinfo = lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]
    try:
        row = check_url("https://evil.example/", timeout=5)
    finally:
        socket.getaddrinfo = real
    assert row["ok"] is False and row["billable"] is False, row
    assert "blocked_url" in row["error"] and "10.1.2.3" in row["error"], row


def test_dns_mixed_public_private_blocked():
    real = socket.getaddrinfo
    socket.getaddrinfo = lambda *a, **k: [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    try:
        row = check_url("https://mixed.example/", timeout=5)
    finally:
        socket.getaddrinfo = real
    assert row["billable"] is False and "blocked_url" in row["error"], row


def test_redirect_to_private_blocked_unbilled():
    calls = []
    real = check._fetch_once

    def fake(url, timeout):
        calls.append(url)
        if len(calls) == 1:
            return {"status": 302, "headers": {"location": "http://127.0.0.1/admin"},
                    "body": b"", "certDaysRemaining": None}
        return real(url, timeout)  # must raise BlockedURLError before fetching

    check._fetch_once = fake
    try:
        row = check_url("https://public.example/", timeout=5)
    finally:
        check._fetch_once = real
    assert row["ok"] is False and row["billable"] is False, row
    assert "blocked_url" in row["error"], row
    assert should_charge(row) is False


def test_charge_only_when_fetched():
    assert should_charge({"billable": True}) is True
    assert should_charge({"billable": False}) is False
    assert should_charge({}) is False
    # Unfetched (DNS failure) rows are never charged.
    row = check_url("https://nonexistent.invalid/", timeout=5)
    assert row["ok"] is False and row["billable"] is False, row
    assert should_charge(row) is False


def test_example_com_live():
    row = check_url("https://example.com/", timeout=15)
    assert row["ok"] is True and row["status"] == 200, row
    assert row["billable"] is True and should_charge(row) is True
    assert row["title"] and "Example" in row["title"], row
    assert len(row["sha256"]) == 64
    assert row["certDaysRemaining"] > 14, row
    assert row["alerts"] == [], row


def test_change_alerts():
    row = check_url("https://example.com/", expected_title="Nope",
                    expected_sha256="0" * 64)
    assert "title_changed" in row["alerts"]
    assert "content_changed" in row["alerts"]


def test_batch_cap_and_shape():
    rows = run_checks(["https://example.com/"] * 3)
    assert len(rows) == 3 and all(r["ok"] and r["billable"] for r in rows)


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
    print("ALL PASS")
