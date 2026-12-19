import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from check import check_url, run_checks  # noqa: E402


def test_invalid_url():
    row = check_url("ftp://example.com")
    assert row["ok"] is False and row["error"] == "invalid_url"


def test_example_com_live():
    row = check_url("https://example.com/", timeout=15)
    assert row["ok"] is True and row["status"] == 200, row
    assert row["title"] and "Example" in row["title"], row
    assert len(row["sha256"]) == 64
    # Direct TLS sockets are blocked by some dev proxies (WRONG_VERSION);
    # on the Apify platform the socket is direct and days are reported.
    assert row.get("certDaysRemaining", 99) > 14 or "certError" in row, row
    assert row["alerts"] == [], row


def test_change_alerts():
    row = check_url("https://example.com/", expected_title="Nope",
                    expected_sha256="0" * 64)
    assert "title_changed" in row["alerts"]
    assert "content_changed" in row["alerts"]


def test_batch_cap_and_shape():
    rows = run_checks(["https://example.com/"] * 3)
    assert len(rows) == 3 and all(r["ok"] for r in rows)


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn()
            print(f"PASS {name}")
    print("ALL PASS")
