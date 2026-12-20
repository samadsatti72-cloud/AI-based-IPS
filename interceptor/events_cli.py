"""Inspect captured events: python -m interceptor.events_cli [--count] [--limit N] [--json]"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Show events captured by the AI-IPS interceptor")
    parser.add_argument("--path", default=os.environ.get("EVENTS_DB_PATH", "data/events.sqlite3"))
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--count", action="store_true", help="print only the number of events")
    parser.add_argument("--json", action="store_true", help="print rows as JSON lines")
    parser.add_argument("--attacks", action="store_true", help="only events labeled sqli or xss")
    args = parser.parse_args(argv)

    try:
        conn = sqlite3.connect(f"file:{args.path}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        print(f"cannot open {args.path}: {exc}", file=sys.stderr)
        return 1
    conn.row_factory = sqlite3.Row
    try:
        where = "WHERE label IN ('sqli', 'xss')" if args.attacks else ""
        if args.count:
            print(conn.execute(f"SELECT COUNT(*) FROM events {where}").fetchone()[0])
            return 0
        rows = conn.execute(f"SELECT * FROM events {where} ORDER BY id DESC LIMIT ?", (args.limit,))
        for row in rows:
            if args.json:
                print(json.dumps(dict(row)))
            else:
                when = time.strftime("%H:%M:%S", time.localtime(row["ts"]))
                query = f"?{row['query']}" if row["query"] else ""
                verdict = ""
                if row["label"] and row["label"] != "normal":
                    verdict = f"  [{row['label']} score={row['score']}"
                    verdict += f" {row['action']}]" if row["action"] else "]"
                elif row["action"] == "banned":
                    verdict = "  [banned client]"
                print(
                    f"{when} {row['client_ip']:<15} {row['method']:<6} {row['path']}{query} "
                    f"-> {row['status']} ({row['latency_ms']:.1f} ms){verdict}"
                )
    except sqlite3.Error as exc:
        print(f"query failed: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
