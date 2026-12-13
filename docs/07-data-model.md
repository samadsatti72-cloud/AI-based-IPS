# 07 Data Model

| Entity | Key fields |
|---|---|
| Event | id, timestamp, client_ip, method, path, masked_payload, features (JSON), score, predicted_label, model_version, action_taken |
| ClientProfile | ip, first_seen, request_count, risk_score, last_action, country, asn |
| Block | id, target (IP/session/account), reason, event_id, created_at, expires_at, created_by (system or admin), status |
| Allowlist | id, type, value, note, created_by |
| Label | id, event_id, analyst_id, verdict (true or false positive), attack_type, created_at |
| Model | id, version, type, metrics (JSON), status (candidate, shadow, live, retired), artifact_path, signature, trained_at |
| Alert | id, event_ids, severity, status, assigned_to, created_at |
| User | id, email, role, password_hash, mfa_enabled |
| AuditLog | id, actor, action, target, timestamp, details |
| Policy | id, attack_type, thresholds, actions, mode |

Relationships are drawn in [diagrams.md](diagrams.md).
