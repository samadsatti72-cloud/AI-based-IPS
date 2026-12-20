# 06 Response Engine

## Response ladder

| Risk score | Action |
|---|---|
| 0 to 30 | Allow, log |
| 31 to 60 | Allow, flag, raise client risk score |
| 61 to 80 | Rate limit or challenge (CAPTCHA, delay) |
| 81 to 95 | Block the request, temporary IP block (for example 15 minutes) |
| 96 to 100 or repeat offender | Longer block (24 hours), alert admin, optionally escalate to a firewall rule |

Thresholds are configurable per attack type.

## Safety rules

- Never block allowlisted entities.
- All blocks expire automatically unless an admin makes them permanent.
- Circuit breaker on abnormal block volume: fall back to Detect mode and alert.
- Every automated action stores its evidence (request, score, features, model version).
- Prevent mode is opt-in; default is Learning mode.

> **Implementation status (slice 4):** block, temporary and long IP bans, allowlists, expiry, the circuit breaker, and manual unban are implemented. Challenge, rate limiting, account lock, and firewall escalation are not. See [23-response-engine-implementation.md](23-response-engine-implementation.md).

## Supported actions

Reject request (403 or 429), IP block via firewall (iptables, nftables, or cloud WAF API), session invalidation, account lock for brute-forced accounts, CAPTCHA challenge, alert notification.
