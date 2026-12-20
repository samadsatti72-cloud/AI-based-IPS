# Changelog

## v0.3.0 - Slice 4: Prevent mode (blocking)

### Added
- `response/` package: `Policy` (thresholds and durations), `Allowlist` (IPs, CIDRs, safe path prefixes), `BlockList` (in-memory lookups, persisted bans, sync from outside), `CircuitBreaker`, and `ResponseEngine`.
- `MODE=prevent`: attacks scoring 81 or more get `403` and the client IP is banned (15 minutes; 24 hours for score 96+ or the third ban within an hour). Banned clients are rejected before the body is read or inspected.
- Learning and Detect modes record `would-block` so Prevent mode can be rehearsed on real traffic.
- Circuit breaker pauses enforcement after a spike of blocks. Allowlists never get blocked. Path allowlists refuse traversal tricks.
- Schema v3: `events.action` and a `blocks` table (additive migration, tested from v1 and v2).
- `python -m interceptor.blocks_cli` (list, ban, unban, unban --all). A running interceptor picks changes up within `BLOCK_SYNC_S`.
- `docker-compose.demo.yml` (Prevent mode, short bans), new environment variables in `.env.example`, `docs/23-response-engine-implementation.md`.
- 59 new tests (258 passing plus 6 expected failures in total). The smoke test now has a Prevent-mode variant (`EXPECT_MODE=prevent`).

### Fixed
- Events for upstream failures (502) lost their detection result.

### Known limits
- IP bans only; no challenge, rate limit, account lock, or firewall integration yet (slice 5 onward).
- Strike counters are in memory. Several replicas learn about bans through a database sync every few seconds.
- Behind a load balancer, set `TRUSTED_PROXIES` and `ALLOWLIST_IPS` before enabling Prevent mode (see docs/23).

## v0.2.0 - Slice 2: detection (labels only, no blocking)

### Added
- `detection/` package: input extraction (path, query, form, JSON, cookies, selected headers), normalization (multi-layer URL decoding, HTML entities, Unicode, SQL comments), 23 signature rules for SQL injection and XSS, 22 numeric features, and a `Detector` that returns a score, a label, signals, and features. See docs/22-detection.md.
- Events now store `score`, `label`, `signals`, `features`, `detect_ms` (schema v2, additive migration from v1, tested).
- `DETECTION_ENABLED` kill switch. Detection is fail-open and never changes what the client receives.
- `scripts/attacks/`: `sqli_login.sh`, `sqli_union.sh`, `xss_probe.sh`, `run_all.sh` with a guard that refuses non-local targets.
- `interceptor.events_cli --attacks` and verdicts in the event listing.
- Tests: 199 passing plus 6 expected failures that document known signature gaps.

### Changed
- `masking` moved from `interceptor/` to the shared `common/` package so `detection/` does not depend on `interceptor/`.
- Detection runs on raw values; masking is applied only to what is stored.
- `smoke_test.sh` also checks that attacks are labeled and not yet blocked.

### Known limits
- Detection only labels. Nothing is blocked in any mode until slice 4.
- Signatures miss some evasions (see docs/22-detection.md); the ML layer in slice 3 is meant to cover them.

## v0.1.0 - Slices 0 and 1

### Added
- `demo_app/`: deliberately vulnerable shop (SQL injection in search and login, reflected XSS in search) and a `/api/echo` test helper. Refuses to bind to non-loopback addresses unless `DEMO_APP_ALLOW_REMOTE=1`.
- `interceptor/`: FastAPI reverse proxy.
  - Forwards all methods, preserves the raw path and query, handles duplicate `Set-Cookie` headers, strips hop-by-hop headers.
  - Adds `X-Request-ID`, rewrites `X-Forwarded-*` (client-supplied values are trusted only from `TRUSTED_PROXIES`).
  - Reserved path prefix `/__ips/` (`/__ips/healthz`, `/__ips/readyz`); other `/__ips/*` paths return 404 and are never forwarded.
  - Returns 502/504 on upstream failure and 413 for oversized bodies.
  - Captures one event per request into SQLite with masking of passwords, tokens, cookies, API keys, and Luhn-valid card numbers. Binary and multipart bodies are not stored.
  - Event writing is asynchronous and batched; a full queue or a failing store drops events and never affects traffic.
- `interceptor/events_cli.py`: read-only viewer for captured events.
- `docker-compose.yml`, Dockerfiles (non-root), `scripts/run_local.sh`, `scripts/smoke_test.sh`.
- 52 automated tests (unit and integration).

### Changed
- Health endpoints moved from `/healthz` and `/readyz` to `/__ips/healthz` and `/__ips/readyz` so they cannot shadow routes of the protected app. Docs and deploy examples updated.

### Known limits (by design for this slice)
- Nothing is detected or blocked yet. `MODE=detect` and `MODE=prevent` are accepted but run as learning (a warning is logged).
- Responses are buffered in memory (no streaming); WebSocket and HTTP upgrade are not proxied.
- SQLite event store, single process. Redis and PostgreSQL arrive in later slices.
