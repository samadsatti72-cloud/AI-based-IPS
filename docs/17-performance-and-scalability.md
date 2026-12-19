# 17 Performance and Scalability

All numbers below are **targets to measure**, not guarantees. Record real results in `docs/benchmarks/` after each slice.

## 1. Latency budget (per request, fast path, p95)

| Stage | Budget |
|---|---|
| Request parse and normalize | 1 ms |
| Allowlist and blocklist lookup (Redis or local cache) | 1 to 2 ms |
| Feature extraction | 2 ms |
| Signature matching (compiled regex set) | 2 to 3 ms |
| ML inference (single light model) | 3 to 5 ms |
| Decision and response | 1 ms |
| Proxy forward overhead | 2 to 4 ms |
| **Total added** | **under 20 ms** |

Measure each stage with timers and export them as metrics. If the total exceeds the budget, fix the biggest stage first.

## 2. Fast path and slow path

- **Fast path (inline, must be quick):** allowlist, blocklist, signatures, one light ML model, decision.
- **Slow path (async, off the request):** heavy models (payload CNN, SHAP explanations), behavior aggregation over long windows, enrichment (GeoIP, threat intel), report data, retraining data.
- The slow path can still act later: it adds a client to the blocklist, which the fast path then enforces on the next request.

## 3. Making the code fast

| Technique | Where | Notes |
|---|---|---|
| Async I/O | Proxy and API | Use an async server (uvicorn with uvloop and httptools) and an async HTTP client with connection pooling and keep-alive to the upstream |
| Multiple workers | Proxy and scoring | One worker per CPU core; scale replicas beyond that |
| Precompile | Signatures | Compile all regexes once at startup into one combined matcher; avoid catastrophic-backtracking patterns and test them with length limits |
| Cache | Allowlist, policy, blocklist | In-process cache with short TTL, Redis as the source of truth |
| Keep feature set small | ML | Drop features that add cost but little accuracy (check with feature importance) |
| Efficient model format | ML | Export tree models to ONNX or a compiled format and benchmark against plain scikit-learn or XGBoost; keep the faster one that gives identical outputs |
| Batch where possible | Scoring | Micro-batch requests (for example a few milliseconds window) only if it improves throughput without breaking the latency budget |
| Avoid pandas in the hot path | Features | Use plain Python or NumPy for single-request feature extraction |
| Limit body inspection | Interceptor | Inspect only the first N kilobytes of the body (configurable); stream large uploads through without full buffering |
| Pipeline writes | Event logging | Write events through a queue and batch inserts into PostgreSQL |
| Redis pipelining | Counters | Update several counters in one round trip |

## 4. Rate limiting and counters

- Sliding-window counters in Redis (sorted sets or token bucket via Lua script for atomic updates).
- Key per client IP and per account for login endpoints.
- Cap memory with key expiry and a maximum number of tracked clients.

## 5. Load balancing

| Question | Recommendation |
|---|---|
| Which layer? | L7 (HTTP) load balancer such as HAProxy or Nginx, since you need real client IPs and health checks on HTTP paths. L4 works with PROXY protocol |
| Algorithm | Least connections, or round robin for uniform requests |
| Sticky sessions? | Not needed, because proxies are stateless and share Redis |
| Health checks | `GET /__ips/healthz` every few seconds; remove a node after consecutive failures; add it back after consecutive successes |
| Real client IP | PROXY protocol or `X-Forwarded-For`, trusted only from the load balancer |
| Timeouts | Set connect, read, and total timeouts on the load balancer and keep them larger than `SCORE_TIMEOUT_MS` |
| TLS | Terminate at the load balancer or an edge proxy; re-encrypt internally if the network is not trusted |
| Load balancer is a single point of failure | Run two with a floating IP (keepalived) or use a managed load balancer |

Example configs: `deploy/haproxy/haproxy.cfg.example`, `deploy/nginx/ips-lb.conf.example`.

## 6. Scaling plan

| Stage | Setup | Notes |
|---|---|---|
| 1 | One host, one proxy worker per core | Meets the first throughput target if the budget holds |
| 2 | Two or more proxy hosts behind a load balancer, shared Redis | Stateless proxies scale linearly until Redis or the app is the limit |
| 3 | Separate scoring workers | Scale scoring on its own when inference is the bottleneck |
| 4 | Redis replication or cluster, PostgreSQL read replicas | When counters or dashboards become the limit |
| 5 | Edge blocking (firewall or CDN WAF) | Offload floods before they reach the IPS |

## 7. Database performance

- Partition the events table by day or week; drop old partitions for retention.
- Index on timestamp, client IP, predicted label, and action.
- Write events in batches from the queue.
- Keep dashboard queries off the primary using read replicas or precomputed aggregates (per-minute counts table).
- Keep raw payloads short (truncate) and masked.

## 8. Backpressure and overload protection

- Bounded queues. When the queue is full, drop low-value work (enrichment) first, never the verdict.
- Concurrency limits per worker. Excess requests get a fast fail-open or 503 according to `FAIL_MODE`.
- Load shedding order: enrichment, explanations, heavy models, behavioral aggregation, then ML, then signatures last.
- Protect the IPS itself with connection limits and request size limits at the edge.

## 9. Benchmarking method

1. Fix the hardware and record it.
2. Baseline: protected app alone (no IPS). Record throughput and p50, p95, p99 latency.
3. With IPS in Learning mode, then Detect, then Prevent. Compare.
4. Tools: Locust (user-like traffic mix), wrk or hey (raw throughput), k6 as an option.
5. Use a realistic mix: mostly normal requests plus a small percentage of attacks.
6. Run long enough to see steady state (several minutes), and repeat three times.
7. Watch CPU, memory, Redis latency, database write lag, and queue depth during the run.
8. Report added latency as the difference from baseline, not absolute numbers.

## 10. Profiling checklist

- `py-spy` or `cProfile` for CPU hot spots.
- `scalene` or `tracemalloc` for memory.
- Redis `SLOWLOG` and `LATENCY` commands.
- PostgreSQL `EXPLAIN ANALYZE` and `pg_stat_statements`.
- Per-stage timing metrics in production.

## 11. Capacity planning formula

Estimated replicas = peak requests per second ÷ (measured requests per second per worker × workers per host × target utilization), rounded up, plus one spare. Use 60 to 70 percent target utilization, and use numbers you measured yourself.
