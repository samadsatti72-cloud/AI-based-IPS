# 19 Observability and Operations

## 1. Logging

- Structured JSON logs with fields: timestamp, level, component, request_id, client_ip (as configured), route, decision, score, model_version, latency_ms.
- Mask secrets and personal data before writing. Never log passwords, tokens, or full card-like numbers.
- Separate streams: application logs, security events (stored in the database), audit log (admin actions).
- Rotate and ship logs to a central store (Loki or ELK) when more than one host is used.

## 2. Metrics (Prometheus style)

| Metric | Type | Why |
|---|---|---|
| `requests_total{decision}` | Counter | Traffic and decisions |
| `request_latency_ms{stage}` | Histogram | Latency budget per stage |
| `added_latency_ms` | Histogram | Overhead of the IPS |
| `attacks_detected_total{type}` | Counter | Attack volume by type |
| `blocks_active`, `blocks_created_total` | Gauge, Counter | Block volume, spike detection |
| `false_positive_labels_total` | Counter | Quality feedback |
| `score_distribution` | Histogram | Drift detection |
| `feature_drift_psi{feature}` | Gauge | Input drift |
| `model_version_info` | Gauge | Which model is live |
| `degradation_level` | Gauge | Health of the system |
| `queue_depth`, `event_write_lag_s` | Gauge | Pipeline health |
| `dependency_up{name}` | Gauge | Redis, database, upstream |
| `errors_total{component,type}` | Counter | Error rates |

## 3. Dashboards

- **Security:** requests per second, attacks by type, top attacking IPs, active blocks, recent alerts, mode.
- **Performance:** p50, p95, p99 added latency, per-stage latency, throughput, CPU and memory.
- **Model health:** score histogram, feature drift, false positive rate from labels, model version history.
- **Reliability:** degradation level, dependency status, queue depth, error rate.

## 4. Alert rules (starting points, tune with real data)

| Alert | Condition | Severity |
|---|---|---|
| High added latency | p95 above 20 ms for 5 minutes | Warning |
| Scoring errors | Error ratio above 1 percent for 5 minutes | Critical |
| Block spike | Blocks per minute several times above the baseline | Critical (breaker also trips) |
| Drift | PSI above threshold on key features for an hour | Warning |
| Dependency down | Redis or database down for 1 minute | Critical |
| Queue growing | Depth rising for 10 minutes | Warning |
| False positive reports | Many false-positive labels in an hour | Warning |
| Certificate expiry | Under 14 days | Warning |
| Disk usage | Above 80 percent | Warning |

## 5. Tracing

Use OpenTelemetry. One trace per request with spans for each stage (parse, lookup, features, signatures, ML, decision, forward). Sample a small percentage in production and keep all traces for errors and slow requests.

## 6. SLOs (examples to adopt after measuring)

| SLO | Target |
|---|---|
| Availability of the protected site through the IPS | 99.9 percent monthly |
| Added latency p95 | Under 20 ms |
| Detection recall on the regression attack suite | Above 95 percent |
| False positive rate on labeled traffic | Under 1 percent |

## 7. Runbooks

**High false positives**
1. Switch to Detect mode.
2. Check the live model version and the latest promotion.
3. Roll back the model if the problem started after a promotion.
4. Add confirmed legitimate clients or paths to the allowlist.
5. Label examples and schedule retraining.

**Latency spike**
1. Check per-stage latency to find the slow stage.
2. Check Redis latency and database write lag.
3. Check CPU saturation and scale out proxy replicas.
4. Disable heavy models or enrichment (degradation level 1 or 2).

**Redis down**
1. Confirm degradation level and fail mode.
2. Restart or fail over Redis.
3. Verify counters repopulate and blocklist is restored from the database.

**Suspected evasion or missed attack**
1. Collect the raw (masked) requests.
2. Add a signature as a quick fix.
3. Add samples to the adversarial test set and retrain.

**Admin lockout**
1. Use the break-glass account stored offline.
2. Check the allowlist and unblock via CLI on the host.

## 8. Operations routine

- Daily: review alerts, active blocks, top attackers.
- Weekly: review false-positive labels, security report, dependency updates.
- Monthly: restore test, rotate secrets as needed, capacity review, retrain if drift is high.
- Quarterly: full attack-suite regression, threat model review.

## 9. Data retention

| Data | Suggested retention |
|---|---|
| Raw masked event payloads | 14 to 30 days |
| Event metadata and features | 90 days |
| Aggregated statistics | 1 year or more |
| Audit log | 1 year or per policy |
| Labeled training data | Keep, versioned |

Retention must follow the privacy rules that apply to the protected site.
