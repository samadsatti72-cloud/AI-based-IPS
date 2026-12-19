# 18 Reliability and Error Handling

## 1. Principle

A security tool must not become the outage. Default behavior on any internal failure is **fail-open** (traffic continues, event flagged, admin alerted). Fail-closed is available as a setting for high-security sites and is applied only to high-risk routes if configured.

## 2. Failure modes and responses

| Failure | Detection | Response | Recovery |
|---|---|---|---|
| Scoring timeout | Timer exceeds `SCORE_TIMEOUT_MS` | Apply `FAIL_MODE`; signatures-only result if available; flag event as unscored | Auto, next request retries scoring |
| Scoring service down | Health check fails, connection errors | Circuit breaker opens; signatures-only mode | Half-open probe, then close |
| Redis down | Command errors or timeouts | Use in-process counters and last-known blocklist cache; alert | Reconnect with backoff; rebuild counters |
| PostgreSQL down | Write errors | Buffer events in the queue (bounded), then spill to local disk; alert | Replay buffered events on recovery |
| Queue full | Queue depth metric | Drop enrichment and explanations first; never drop verdicts | Scale workers |
| Model file invalid or tampered | Signature check fails at load | Keep previous model; alert | Fix artifact, redeploy |
| Model returns NaN or out-of-range score | Output validation | Ignore ML score for that request, use signatures | Log and investigate features |
| Protected app down | Upstream errors | Return 502 with a plain error page; do not count as an attack | Health checks, load balancer removes node |
| Block spike (possible bad model) | Blocks per minute above threshold | Circuit breaker drops to Detect mode and alerts | Admin reviews, re-enables Prevent |
| Config invalid | Startup validation | Refuse to start; keep old instances running during rolling deploy | Fix config |
| Clock skew | NTP monitoring | Alert; use monotonic clocks for durations | Fix NTP |
| Disk full | Disk metrics | Rotate logs, alert early at 80 percent | Expand or purge |

## 3. Timeouts, retries, and breakers

- **Every network call has a timeout.** No call waits forever.
- **Retries:** only for idempotent operations, at most 2 retries, exponential backoff with jitter, and never inside the request fast path for scoring.
- **Circuit breaker:** open after N consecutive failures or a failure ratio over a window; half-open after a cooldown; close after successes.
- **Bulkheads:** separate connection pools and worker limits for scoring, Redis, database, and upstream, so one slow dependency cannot exhaust everything.
- **Idempotency:** block creation and event writes use unique keys so replays do not duplicate.

## 4. Graceful degradation levels

| Level | Condition | Behavior |
|---|---|---|
| 0 Normal | All healthy | Full detection and response |
| 1 Reduced | Slow path or enrichment unavailable | No explanations or enrichment; verdicts continue |
| 2 Rules only | ML unavailable | Signatures and rate limits only |
| 3 Pass-through | Scoring and Redis unavailable | Fail-open, log what is possible, alert |
| 4 Locked | Admin chooses fail-closed on sensitive routes | Block requests on those routes if scoring fails |

The current level is a metric and is shown on the dashboard.

## 5. Error handling conventions in code

- Define an exception hierarchy: `IPSError` with `ConfigError`, `DependencyError`, `ValidationError`, `ModelError`, `PolicyError`.
- Catch at boundaries (HTTP handler, queue consumer, scheduled job), not deep inside logic.
- Never swallow exceptions silently. Log with context (request id, component, model version) and increment an error counter.
- Clients never see stack traces or internal messages. They get a generic error and a request id.
- Use typed results for expected failures (for example `ScoreResult(status="unscored", reason="timeout")`).
- Validate inputs at every boundary: size limits, encodings, header counts, JSON depth.
- Validate model inputs and outputs (finite numbers, expected ranges, expected feature count and order).
- Every request gets a unique `X-Request-ID` propagated through all components and logs.

## 6. Health endpoints

| Endpoint | Meaning | Used by |
|---|---|---|
| `/__ips/healthz` (liveness) | Process is running | Orchestrator restarts if failing |
| `/__ips/readyz` (readiness) | Dependencies reachable and model loaded | Load balancer sends traffic only if ready |
| `/metrics` | Prometheus metrics | Monitoring |

Readiness checks must be cheap and must not themselves overload dependencies.

## 7. Data integrity

- Event writes are append-only. The audit log is write-once (hash-chained entries are a stretch goal).
- Database migrations are versioned, reversible, and backward compatible for one release.
- Model registry entries record training data version, code commit, and metrics.

## 8. Resilience testing (chaos checklist)

Run before every release candidate:
- [ ] Kill the scoring service during load; confirm fail-open and breaker behavior.
- [ ] Stop Redis; confirm degradation level 3 or 2 and recovery.
- [ ] Stop PostgreSQL; confirm buffering and replay.
- [ ] Add 500 ms latency to Redis; confirm timeouts hold the latency budget.
- [ ] Send malformed requests (huge headers, invalid UTF-8, slow body, oversized body); confirm no crash.
- [ ] Load a corrupted model file; confirm the previous model stays live.
- [ ] Push a deliberately bad model in shadow; confirm the gate blocks promotion.
- [ ] Flood past capacity; confirm load shedding order and no crash.
- [ ] Rolling restart under load; confirm no dropped requests.

## 9. Code-level error checking

- Static: ruff, mypy (strict on core modules), bandit for security smells.
- Tests: unit tests for each failure path above, property-based tests (Hypothesis) for feature extraction and normalization with random and malformed inputs.
- Fuzzing the request parser and signature matcher with generated inputs, to find crashes and slow patterns.
- Regex safety tests: time each signature against long and adversarial strings.
