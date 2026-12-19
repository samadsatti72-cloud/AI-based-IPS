# Benchmark: slice 1 (pass-through proxy with capture)

**Treat this as a rough development figure, not a performance claim.**

| Item | Value |
|---|---|
| Date | 2026-12-19 |
| Environment | Development sandbox (shared container), Python 3.12, one uvicorn worker per process |
| Tool | Sequential Python httpx client, one keep-alive connection |
| Request | `GET /api/health` (tiny JSON response) |
| Sample | 30 warm-up, then 300 timed requests per target |

| Target | p50 | p95 | p99 |
|---|---|---|---|
| Demo app directly (`:8001`) | 0.67 ms | 0.81 ms | 1.02 ms |
| Through interceptor (`:8080`) | 2.54 ms | 2.76 ms | 2.93 ms |
| **Added** | **1.87 ms** | **1.95 ms** | |

What this does not show: concurrency, throughput (requests per second), large bodies, a realistic traffic mix, or any detection cost (there is none yet). The budget in docs/17 (under 20 ms added at p95) will be re-measured with Locust once detection exists.
