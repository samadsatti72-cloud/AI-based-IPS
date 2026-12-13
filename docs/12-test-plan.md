# 12 Test Plan

| Type | What is tested |
|---|---|
| Unit | Feature extraction, rule matching, policy decisions |
| Integration | Interceptor to detection to response to database |
| ML evaluation | Precision, recall, F1, false positive rate on held-out and cross-dataset tests |
| Attack simulation | OWASP ZAP and sqlmap against the demo app test copy only |
| Load | Locust at target rates; verify latency budget |
| Failure | Kill the IPS (confirm fail-open); flood it (confirm stability) |
| Security | Auth, RBAC, injection tests on the IPS API and dashboard |
| Regression | Re-run the attack suite before every model promotion |

## Targets

Recall above 95%, false positive rate below 1%, p95 added latency under 20 ms, at least 1,000 requests per second on one modest server.

## Legal and ethical note

Run attack simulations only against systems you own or have written permission to test.
