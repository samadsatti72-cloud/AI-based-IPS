# 03 Added Features

## Detection quality
1. Hybrid engine: signatures for known attacks, ML for variants.
2. Unsupervised anomaly detection trained on this site's normal traffic.
3. Behavioral profiling per client (rate, path diversity, error ratio, timing).
4. Risk score per client (0 to 100) that accumulates over time.
5. Explainable detections.

## Safe automation
6. Graduated response ladder: log, challenge or rate limit, temporary block, longer block.
7. Dry-run / shadow mode.
8. Auto-rollback of blocks after a false-positive verdict, plus automatic expiry.
9. Allowlist protection so admins and monitors are never locked out.
10. Circuit breaker: if blocks spike, drop to Detect mode and alert an admin.

## Robust ("healthy") machine learning
11. Drift monitoring.
12. Adversarial and poisoning defense.
13. Human-in-the-loop retraining (only analyst-approved labels).
14. Model registry with evaluation gate.
15. Class imbalance handling.

## Operations
16. Threat intelligence feed integration.
17. GeoIP and ASN context.
18. Honeypot endpoints (fake admin pages) giving near-certain attack labels.
19. MITRE ATT&CK and OWASP Top 10 tagging.
20. Incident timeline view grouping related events.
