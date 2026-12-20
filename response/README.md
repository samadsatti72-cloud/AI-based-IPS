# response

Decides what to do with a scored request (slice 4). No dependency on `interceptor/`.

`policy.py` thresholds · `allowlist.py` never-block list · `blocklist.py` active bans · `breaker.py` circuit breaker · `engine.py` the decision.

Details, safety rules, and operating notes: docs/23-response-engine-implementation.md.
