# interceptor

The reverse proxy in front of the protected app (`python -m interceptor`).

| File | Role |
|---|---|
| `proxy.py` | Request handling: ban check, detection, decision, forward, event capture |
| `config.py` | Settings from environment variables (validated at startup) |
| `clientip.py` | Real client address, trusting `X-Forwarded-For` only from `TRUSTED_PROXIES` |
| `store.py` | SQLite event and ban store, migrations, async batch writer |
| `events_cli.py` | `python -m interceptor.events_cli` shows captured events |
| `blocks_cli.py` | `python -m interceptor.blocks_cli` lists, adds, and lifts bans |

Reserved paths: `/__ips/healthz` and `/__ips/readyz`. See docs/04 and docs/23.
