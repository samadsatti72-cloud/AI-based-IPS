# 13 Build Roadmap (Vertical Slices)

Each slice: branch, build, test, commit, tag. Work starts only when the project owner says "build".

| Slice | Deliverable | Done when |
|---|---|---|
| 0 | Repo, Docker Compose, small vulnerable demo app | Demo app runs and is reachable through the proxy. **Status: done (v0.1.0)** |
| 1 | Interceptor + logging in Learning mode | Requests captured and stored with masked payloads. **Status: done (v0.1.0)** |
| 2 | Feature extraction + signature rules for SQLi and XSS | Known payloads detected in unit tests. **Status: done (v0.2.0)** |
| 3 | First ML model (XGBoost on CSIC 2010) + scoring endpoint | Meets metric targets on the test set |
| 4 | Response engine: allow, block, temporary IP block, allowlist, expiry | SQLi on the demo app is blocked automatically. **Status: done (v0.3.0).** Challenge and rate limiting moved to slice 5 |
| 5 | Behavioral detection: brute force and floods (Redis counters) | Login brute force triggers rate limit then block |
| 6 | Dashboard and API: events, blocks, unblock, mode switch | Admin can see and undo actions |
| 7 | Feedback labels, retraining pipeline, model registry, rollback | New model promotes only after passing gates |
| 8 | Anomaly detection, drift monitoring, circuit breaker | Drift alert and auto-fallback demonstrated |
| 9 | Notifications, reports, explainability (SHAP) | Email/webhook alerts and PDF reports work |
| 10 | Hardening, load testing, documentation | Latency and security targets met |
