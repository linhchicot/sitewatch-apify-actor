"""Apify Actor entrypoint. Falls back to plain stdout JSON when the Apify
SDK is not installed, so the same code is testable locally."""
import asyncio
import json
import sys

from check import run_checks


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
            # Pay-per-event: one billable event per URL actually checked.
            # No-op until PPE pricing is configured in the Console.
            try:
                await Actor.charge("url-checked")
            except Exception:
                pass


if __name__ == "__main__":
    asyncio.run(main())
