"""Apify Actor entrypoint. Falls back to plain stdout JSON when the Apify
SDK is not installed, so the same code is testable locally."""
import asyncio
import json
import sys

from check import run_checks


def should_charge(row):
    """Pay-per-event only for URLs actually fetched (HTTP response received).

    Invalid, blocked (private/SSRF), DNS-failed, timed-out or otherwise
    unfetched URLs have billable=False and are never charged.
    """
    return bool(row.get("billable"))


async def main():
    try:
        from apify import Actor
    except ImportError:
        data = json.load(sys.stdin) if not sys.stdin.isatty() else {}
        rows = run_checks(data.get("urls", []), data.get("timeoutSeconds", 15),
                          data.get("expected"))
        print(json.dumps(rows, indent=2))
        return
    async with Actor:
        data = await Actor.get_input() or {}
        urls = data.get("urls", [])
        rows = run_checks(urls, data.get("timeoutSeconds", 15), data.get("expected"))
        for row in rows:
            await Actor.push_data(row)
            # Pay-per-event: one billable event per URL actually fetched.
            # Invalid/blocked/unfetched URLs are pushed for visibility but
            # never charged. No-op until PPE pricing is set in the Console.
            if should_charge(row):
                try:
                    await Actor.charge("url-checked")
                except Exception:
                    pass


if __name__ == "__main__":
    asyncio.run(main())
