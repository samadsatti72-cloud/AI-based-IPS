# Benchmark: slice 2 (detection on the request path)

**Treat this as a rough development figure, not a performance claim.**

| Item | Value |
|---|---|
| Date | 2026-12-19 |
| Environment | Development sandbox (shared container), Python 3.12, one uvicorn worker per process |
| Tool | Sequential Python httpx client, one keep-alive connection, 3 rounds of 400 requests (medians of the rounds) |
| Request | `GET /search?q=wireless+headphones&page=2&sort=price` with `User-Agent` and `Cookie` headers |

| Target | p50 | p95 | p99 |
|---|---|---|---|
| Demo app directly | 0.64 ms | 0.78 ms | 0.86 ms |
| Interceptor, detection off | 2.22 ms | 2.45 ms | 2.63 ms |
| Interceptor, detection on | 2.40 ms | 2.66 ms | 3.22 ms |

| Cost | p50 | p95 |
|---|---|---|
| Proxy hop (off vs direct) | | 1.68 ms |
| **Detection (on vs off)** | **0.18 ms** | **0.20 ms** |

The detector also records its own time per event (`detect_ms`): 1,330 events in the end-to-end run averaged 0.14 ms with a maximum of 0.48 ms.

Worst case: every adversarial 20,000-character input in `tests/unit/test_detection.py` finishes in under 100 ms (enforced by the test suite).

What this does not show: concurrency, throughput, large bodies, a realistic traffic mix, or the cost of the ML model (arrives in slice 3). The latency budget in doc 17 (detection 5 to 8 ms) has plenty of room so far.
