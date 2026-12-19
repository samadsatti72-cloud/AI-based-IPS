# 20 Security Hardening Checklist

## Network
- [ ] Only ports 80 and 443 public. SSH restricted by IP and key-only login.
- [ ] Internal services on a private network (Docker network or VPC subnet).
- [ ] Protected app, Redis, PostgreSQL not reachable from outside.
- [ ] Egress limited to what is needed (updates, threat feeds, notifications).

## Client IP handling
- [ ] `X-Forwarded-For` trusted only from configured load balancers or CDNs (`TRUSTED_PROXIES`).
- [ ] Take the rightmost untrusted address in the chain, not the leftmost.
- [ ] Never allowlist by a header an attacker can set.

## Proxy correctness
- [ ] Reject ambiguous requests (conflicting `Content-Length` and `Transfer-Encoding`).
- [ ] Limit header size and count, URL length, and body size.
- [ ] Normalize encoding before inspection (URL decoding, double encoding, Unicode, case, comments) so attackers cannot hide payloads.
- [ ] Timeouts on slow clients (header and body) to resist slow-request attacks.

## Application and API
- [ ] Authentication with strong password hashing (argon2 or bcrypt) and MFA for admins.
- [ ] Role-based access control checked server-side on every endpoint.
- [ ] CSRF protection on the dashboard, secure and HttpOnly cookies, SameSite set.
- [ ] Security headers: HSTS, CSP, X-Content-Type-Options, X-Frame-Options or frame-ancestors.
- [ ] Rate limiting and lockout on admin login.
- [ ] Parameterized queries everywhere; output encoding in the dashboard.
- [ ] The internal scoring endpoint (`/internal/v1/score`) is not exposed publicly and requires service authentication.

## Secrets and keys
- [ ] Secrets in environment variables or a secrets manager, never in Git or images.
- [ ] Separate keys for model signing, sessions, and database.
- [ ] Rotation procedure documented and tested.

## Containers and hosts
- [ ] Run as non-root, read-only filesystems where possible, drop capabilities.
- [ ] Pinned base image versions, minimal images.
- [ ] Resource limits (CPU, memory) on every container.
- [ ] Automatic OS security updates.

## Supply chain
- [ ] Pin dependencies with hashes where possible.
- [ ] Scan dependencies and images in CI (pip-audit, npm audit, Trivy or similar).
- [ ] Generate an SBOM for releases.
- [ ] Review any new dependency (the rule in RULES.md).

## ML-specific
- [ ] Signed model artifacts verified at load time.
- [ ] Signed, versioned datasets with recorded checksums.
- [ ] Only reviewed labels enter training; per-client contribution capped.
- [ ] Adversarial test suite run before every promotion.
- [ ] Explanations and scores are not returned to external clients (prevents attackers from probing the model).

## Privacy
- [ ] Mask sensitive fields before storage.
- [ ] Retention limits enforced automatically.
- [ ] Access to raw payloads restricted to the analyst role and logged.
- [ ] Data export and delete procedures documented.
