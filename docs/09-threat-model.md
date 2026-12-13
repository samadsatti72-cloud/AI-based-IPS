# 09 Threat Model (Security of the IPS Itself)

| Threat | Control |
|---|---|
| Attacker floods the IPS to cause DoS | Edge rate limiting, fail-open, async processing |
| Attacker tries to get admins or customers blocked | Allowlists, expiry, circuit breaker, challenge before block |
| ML evasion with crafted payloads | Hybrid signatures, adversarial test set, retraining |
| Training data poisoning | Reviewed labels, contribution caps, signed datasets |
| Admin account takeover | MFA, RBAC, session timeouts, audit log |
| Secrets leakage | Environment-based secrets, none in logs or code |
| Model file tampering | Signed model artifacts verified at load |
| Sensitive data in logs | Field masking and retention limits |
| Injection into the IPS dashboard or API | Parameterized queries, output encoding, server-side validation |
