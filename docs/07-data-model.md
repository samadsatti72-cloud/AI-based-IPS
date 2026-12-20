# 07 Data Model

| Entity | Key fields |
|---|---|
| Event | id, request_id, ts, client_ip, method, path, query, headers (masked), body (masked), body_truncated, status, latency_ms, upstream_ms, mode, error, **score, label, signals (JSON), features (JSON), detect_ms, action** (schema v3; action is allow, flag, would-block, block, banned, or allowlisted). Planned: model_version |
| ClientProfile | ip, first_seen, request_count, risk_score, last_action, country, asn |
| Block | id, target (client IP; sessions and accounts later), reason, score, request_id (the event that caused it), created_at, expires_at, created_by (system or admin), status (active or lifted) |
| Allowlist | id, type, value, note, created_by |
| Label | id, event_id, analyst_id, verdict (true or false positive), attack_type, created_at |
| Model | id, version, type, metrics (JSON), status (candidate, shadow, live, retired), artifact_path, signature, trained_at |
| Alert | id, event_ids, severity, status, assigned_to, created_at |
| User | id, email, role, password_hash, mfa_enabled |
| AuditLog | id, actor, action, target, timestamp, details |
| Policy | id, attack_type, thresholds, actions, mode |

Relationships are drawn in [diagrams.md](diagrams.md).
