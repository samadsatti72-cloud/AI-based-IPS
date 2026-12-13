# 02 Requirements

## Functional requirements

| ID | Requirement |
|---|---|
| FR-1 | Capture every inbound HTTP request and response metadata passing through the protected site. |
| FR-2 | Extract features from each request and from per-client sessions. |
| FR-3 | Score every request with the ML engine and return an attack probability and attack type. |
| FR-4 | Combine ML score with rule-based signatures (hybrid detection). |
| FR-5 | Apply an automatic response according to a configurable policy. |
| FR-6 | Support three modes: Learning (observe only), Detect (alert only), Prevent (auto-block). |
| FR-7 | Maintain allowlists (trusted IPs, paths, users) that are never blocked automatically. |
| FR-8 | Every block is time-limited by default and reversible by an administrator. |
| FR-9 | Log all events, scores, and actions in an immutable audit trail. |
| FR-10 | Provide an admin dashboard: live traffic, alerts, blocked clients, attack statistics. |
| FR-11 | Send notifications (email, webhook, Slack) for high-severity incidents. |
| FR-12 | Let analysts label events as true or false positive; labels feed retraining. |
| FR-13 | Support scheduled and manual retraining with evaluation gates before deployment. |
| FR-14 | Support model versioning, shadow testing, and rollback. |
| FR-15 | Provide a REST API for integration and automation. |
| FR-16 | Generate periodic security reports (daily, weekly) as PDF or HTML. |
| FR-17 | Provide an explanation for each detection (top contributing features). |
| FR-18 | Role-based access control for all admin functions. |

## Non-functional requirements

| ID | Category | Requirement |
|---|---|---|
| NFR-1 | Performance | Added latency under 20 ms per request at p95 for the fast path. |
| NFR-2 | Throughput | At least 1,000 requests per second on a single modest server in v1. |
| NFR-3 | Accuracy | Recall above 95% and false positive rate below 1% on the held-out test set. |
| NFR-4 | Availability | Fail-open by default. Fail-closed is optional. |
| NFR-5 | Security | IPS itself hardened: authenticated admin, encrypted secrets, signed model files. |
| NFR-6 | Scalability | Stateless detection workers that scale horizontally. |
| NFR-7 | Privacy | Mask sensitive fields before logging or training. |
| NFR-8 | Maintainability | Modular layers: UI, business logic, data access, ML. |
| NFR-9 | Observability | Metrics for latency, score distribution, block counts, model drift. |
| NFR-10 | Compliance | Retention limits and export/delete options for logged data. |
