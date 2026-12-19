# Changelog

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
