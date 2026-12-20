# 23 Response engine (slice 4): blocking, bans, allowlist, breaker

Implemented in `response/` and wired into `interceptor/proxy.py`. This is the part that makes AI-IPS a prevention system: in **Prevent mode**, attacks are rejected with `403` and the client address is banned for a while.

## Modes

| Mode | Behavior |
|---|---|
| `learning` (default) | Forward everything. Record what Prevent mode would have done (`would-block`). |
| `detect` | Same as learning for now. Alert delivery (email, webhook) arrives in slice 9. |
| `prevent` | Reject attacks, ban the client, reject banned clients. Opt-in. |

## Request flow in Prevent mode

1. **Banned client?** A cheap lookup before the body is read or anything is inspected. A banned client gets `403` (event action `banned`, about 0.15 ms of server time in a small test).
2. **Inspect** (slice 2): score and label.
3. **Decide** by score:

| Score | Action | What happens |
|---|---|---|
| 0 to 30 | `allow` | Forwarded |
| 31 to 80 | `flag` | Forwarded, recorded. (Challenge and rate limiting arrive in slice 5.) |
| 81 and above | `block` | `403`, the request never reaches the app, the client is banned |
| 81 and above, allowlisted client or path | `allowlisted` | Forwarded, recorded with its attack label |
| 81 and above, circuit breaker open | `would-block` | Forwarded, recorded |

4. **Ban length:** 15 minutes (`BAN_SECONDS`). A score of 96 or more, or the third ban within an hour (`REPEAT_STRIKES`, `STRIKE_WINDOW_S`), earns 24 hours (`LONG_BAN_SECONDS`).
5. The client only ever sees `403 Forbidden`. No score, rule, or ban details are returned. The event row has the evidence (rule ids, location, features, request id).

## Safety rules (all implemented and tested)

| Rule | How |
|---|---|
| Never block allowlisted clients | `ALLOWLIST_IPS` (IPs and CIDRs) and `ALLOWLIST_PATHS` (prefixes). Existing bans are ignored for allowlisted IPs. |
| Path allowlist cannot be abused | A path only matches if it is plain: no `..`, `//`, backslash, or `%` escapes. `/status/../admin` and `/status/%2e%2e/admin` do not count as `/status`. |
| Bans always expire | Every ban has an end time. Lookups drop expired bans. |
| Bans are reversible | `python -m interceptor.blocks_cli unban <ip>` (or `--all`). Picked up within `BLOCK_SYNC_S` seconds. |
| Circuit breaker | More than `BREAKER_MAX_BLOCKS_PER_MIN` blocks in 60 seconds pauses enforcement (existing bans too) for `BREAKER_COOLDOWN_S`, logs an `ERROR`, and keeps recording `would-block`. |
| Health checks keep working | `/__ips/healthz` and `/__ips/readyz` are answered before any ban check. |
| Fail-open | If detection fails, nothing is blocked. If the database write for a ban fails, the ban still works from memory and `persist_errors` is counted. |
| Burst safe | 40 parallel attacks from one client create exactly one ban. |
| Bans survive restarts | Stored in the `blocks` table (schema v3) and reloaded at startup. |

## Operating it

```bash
# run in Prevent mode locally
MODE=prevent bash scripts/run_local.sh

# Docker, demo settings (60 second bans)
docker compose -f docker-compose.yml -f docker-compose.demo.yml up --build

# see and change bans
python -m interceptor.blocks_cli list
python -m interceptor.blocks_cli ban 203.0.113.5 --minutes 30 --reason "scanner"
python -m interceptor.blocks_cli unban 203.0.113.5
python -m interceptor.blocks_cli unban --all
# Docker: docker compose exec proxy python -m interceptor.blocks_cli list

python -m interceptor.events_cli --attacks     # shows [sqli score=90 block]
```

## Before you enable Prevent mode on a real site

1. **Set `TRUSTED_PROXIES`** to your load balancer or CDN addresses. Without it, every visitor behind a load balancer appears to share the balancer's IP, and one attack would ban everyone. The interceptor logs a warning at startup if Prevent mode runs with it empty.
2. **Put your own admin addresses, monitoring, and payment or webhook callers in `ALLOWLIST_IPS`** (or their endpoints in `ALLOWLIST_PATHS`).
3. **Run Learning, then Detect, for a while** and read the `would-block` events. Every `would-block` on legitimate traffic is a false positive you would have caused.
4. Keep the rollback ready: switch `MODE` back and `unban --all`.
5. Remember shared addresses: many users behind one office or mobile carrier address share a ban.

## Docker Desktop demo caveat

On Windows and macOS, requests from your browser and from your attack scripts reach the proxy from the same Docker gateway address. After an attack in Prevent mode your own browser gets `403` too until the ban ends. This is the system working. Use `docker-compose.demo.yml` (short bans) and `unban --all` between demo steps.

## Limits of this slice

- Bans are per IP address only. Account lockout and session kill are not implemented.
- No challenge or rate limit yet (slice 5, with Redis counters). Scores 61 to 80 are only flagged.
- Strike counters live in memory, so a restart resets repeat-offender tracking (the bans themselves persist).
- One interceptor process. Several replicas share bans through the database sync (every `BLOCK_SYNC_S` seconds), so a ban can take a few seconds to reach the other replicas. Redis in slice 5 removes this delay.
- No firewall or CDN integration. Blocking happens at the interceptor.
- Block decisions use the signature score only; the ML model arrives in slice 3.
- Not yet run inside Docker by me; the same code paths were tested with real processes.

## Measured (small end-to-end run, 13 requests, development sandbox)

| Action | Requests | Average | Max |
|---|---|---|---|
| allow (forwarded) | 6 | 2.93 ms | 3.54 ms |
| block (inspected, rejected) | 2 | 1.25 ms | 1.40 ms |
| banned (rejected before inspection) | 5 | 0.15 ms | 0.19 ms |

A rejected attack never reaches the app, so blocked traffic is cheaper than forwarded traffic. These are tiny samples and not a benchmark.
