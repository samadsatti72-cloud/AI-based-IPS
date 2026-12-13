# 04 Architecture

See [diagrams.md](diagrams.md) for the drawings.

## Layers

1. **Traffic Interceptor:** reverse proxy (FastAPI in v1; Nginx later) forwarding requests to the protected app and sending request metadata to the detection pipeline. Holds the request until a verdict returns.
2. **Feature Extraction Service:** turns raw requests into numeric features (payload length, special character ratio, entropy, request rate, keyword hits, header anomalies).
3. **Detection Engine:** signature rules plus ML models; outputs a score, a label, and an explanation.
4. **Decision and Response Engine:** applies policy, allowlists, and the response ladder; executes actions (block IP, rate limit, challenge, kill session).
5. **Data Layer:** event store, client profiles, blocklists, labels, model registry, audit log.
6. **Management Layer:** admin dashboard, REST API, notifications, reports.

A separate **ML Training Pipeline** runs offline: ingest, clean, features, train, evaluate, register, deploy.

## Request path (fast path)

1. Interceptor receives request and normalizes it.
2. Allowlist check.
3. Features extracted; Redis counters updated for client behavior.
4. Signatures run first; ML models score next.
5. Combined score goes to the response engine.
6. Verdict applied; event and evidence written asynchronously.
7. If allowed, request is forwarded to the protected app.

## Failure behavior

- Detection timeout: fail-open by default, event flagged as unscored.
- Redis or DB down: continue with signatures only, raise an admin alert.
- Model load failure (bad signature): keep previous model, alert.
