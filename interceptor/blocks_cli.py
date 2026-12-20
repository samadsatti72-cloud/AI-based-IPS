"""Manage bans from the command line (the dashboard replaces this in slice 6).

    python -m interceptor.blocks_cli list [--all]
    python -m interceptor.blocks_cli ban 203.0.113.5 --minutes 30 [--reason "why"]
    python -m interceptor.blocks_cli unban 203.0.113.5
    python -m interceptor.blocks_cli unban --all

A running interceptor picks up changes within BLOCK_SYNC_S seconds (default 5).
Docker: docker compose exec proxy python -m interceptor.blocks_cli list
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
import time

from response.blocklist import Block

from .store import EventStore


def _fmt(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="List, add, and lift AI-IPS client bans")
    parser.add_argument("--path", default=os.environ.get("EVENTS_DB_PATH", "data/events.sqlite3"))
    sub = parser.add_subparsers(dest="command", required=True)

    lst = sub.add_parser("list", help="show bans")
    lst.add_argument("--all", action="store_true", help="include expired and lifted bans")

    ban = sub.add_parser("ban", help="ban a client manually")
    ban.add_argument("ip")
    ban.add_argument("--minutes", type=int, default=15)
    ban.add_argument("--reason", default="manual ban")

    unban = sub.add_parser("unban", help="lift a ban")
    unban.add_argument("ip", nargs="?")
    unban.add_argument("--all", action="store_true", help="lift every active ban")

    args = parser.parse_args(argv)
    store = EventStore(args.path)
    try:
        now = time.time()
        if args.command == "list":
            rows = store.list_blocks(only_active=not args.all, now=now)
            if not rows:
                print("no bans")
            for r in rows:
                state = r["status"] if r["expires_at"] > now else "expired"
                print(
                    f"{r['target']:<40} until {_fmt(r['expires_at'])}  {state:<7} "
                    f"{r['created_by']:<6} {r['reason']}"
                )
        elif args.command == "ban":
            try:
                ip = str(ipaddress.ip_address(args.ip))
            except ValueError:
                print(f"not a valid IP address: {args.ip}", file=sys.stderr)
                return 2
            if args.minutes <= 0:
                print("--minutes must be greater than zero", file=sys.stderr)
                return 2
            store.save_block(
                Block(ip, args.reason, 100, "manual", now, now + args.minutes * 60, "admin")
            )
            print(f"banned {ip} for {args.minutes} minutes")
        else:  # unban
            if args.all:
                print(f"lifted {store.lift_all_blocks()} ban(s)")
            elif args.ip:
                store.lift_block(args.ip)
                print(f"lifted ban on {args.ip}")
            else:
                print("give an IP address or --all", file=sys.stderr)
                return 2
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
