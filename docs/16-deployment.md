# 16 Deployment Guide

## 1. Environments

| Environment | Purpose | Where | Mode |
|---|---|---|---|
| dev | Daily development | Laptop, Docker Compose | Any |
| demo | Presentations and live attack demos | Laptop (preferred) or one cloud VM | Switchable |
| staging | Pre-production tests with real-like traffic | One VM or small cluster | Detect |
| production | Protecting a real site | VM pair behind a load balancer, or Kubernetes | Learning, then Detect, then Prevent |

## 2. Integration patterns

| Pattern | How it works | Can block? | Added latency | Best for |
|---|---|---|---|---|
| Reverse proxy (v1 default) | DNS or upstream points at AI-IPS, which forwards clean traffic to the app | Yes | One extra hop | Simple installs, demos |
| Nginx `auth_request` sidecar | Nginx asks the scoring service for a verdict before proxying | Yes | Small | Production, lower overhead |
| App middleware | FastAPI/Express/Django plugin calls the scoring API | Yes | Smallest (in-process call plus API) | Single-framework apps |
| Log-only (tap) | IPS reads access logs or a mirrored copy of traffic | No (alerts, or pushes bans to a firewall) | None | Safest first try on a live site |
| Firewall/WAF push | IPS sends bans to iptables, nftables, or a cloud WAF API | Yes, at the edge | None on the request path | Large floods, repeat offenders |

## 3. Reference topology (single host)

```
Internet
   |
[ Caddy / Nginx : TLS termination, port 443 ]
   |
[ ai-ips-proxy : port 8080 ]  --->  [ protected app : internal only ]
   |        \
   |         +--> [ scoring service : internal ]
   |         +--> [ Redis ]  counters, blocklist cache, queue
   |
[ API + response engine ] <--> [ PostgreSQL ]
[ dashboard : behind login ]
[ ML worker : offline training, separate container ]
```

Rules for this topology:
- The protected app is not reachable from the internet. It listens only on the internal Docker network.
- The dashboard and API are on a separate hostname, behind login and, ideally, an IP allowlist.
- Redis and PostgreSQL are never published to the host.

## 4. Reference topology (scaled, with load balancer)

```
Clients -> [ L4/L7 Load balancer (HAProxy or Nginx) ]
                 |           |           |
          [ ips-proxy 1 ] [ ips-proxy 2 ] [ ips-proxy N ]   (stateless)
                 \           |           /
                  [ Redis (shared state) ]  [ PostgreSQL primary ]
                                |
                       [ scoring workers ] (scaled separately)
                                |
                       [ protected app pool ]
```

Key points:
- Proxy and scoring workers hold no state. All shared state (client counters, blocklists, rate-limit windows) lives in Redis so any instance gives the same verdict.
- Load balancer health checks call `/__ips/healthz` on each proxy and remove failed nodes.
- Example configs: `deploy/haproxy/haproxy.cfg.example` and `deploy/nginx/ips-lb.conf.example`.
- Pass the real client IP using `X-Forwarded-For` or PROXY protocol, and trust it only from the load balancer's address (see docs/20).

## 5. Container layout

Example file: `deploy/docker-compose.example.yml` (reference only; real compose file arrives in slice 0).

| Service | Image base | Exposed | Notes |
|---|---|---|---|
| proxy | python:3.11-slim | 8080 (behind TLS) | Stateless, scale with replicas |
| scoring | python:3.11-slim | internal | Loads signed model at start |
| api | python:3.11-slim | internal, then via TLS host | Admin API and response engine |
| dashboard | node build, served by nginx | internal | Static files |
| postgres | postgres | none | Named volume, backups |
| redis | redis | none | Persistence optional, set memory limit |
| ml-worker | python:3.11-slim | none | Run on demand |
| demo-app | OWASP Juice Shop or `demo_app` | internal | Demo environment only |

## 6. Configuration

All config through environment variables (`.env.example` lists them). Validate at startup and refuse to start on a missing or malformed value.

| Variable | Meaning |
|---|---|
| `MODE` | learning, detect, or prevent |
| `UPSTREAM_URL` | Protected app address |
| `DATABASE_URL`, `REDIS_URL` | Backing stores |
| `SECRET_KEY`, `MODEL_SIGNING_KEY` | Secrets (never committed) |
| `FAIL_MODE` | open (default) or closed |
| `SCORE_TIMEOUT_MS` | Max wait for scoring before applying `FAIL_MODE` |
| `TRUSTED_PROXIES` | Addresses allowed to set `X-Forwarded-For` |

## 7. Step-by-step: single VM deployment

1. Create a Linux VM (2 vCPU, 4 GB RAM is a reasonable start; confirm with load tests).
2. Install Docker and the Compose plugin. Enable automatic security updates.
3. Open only ports 80 and 443 (and SSH from your own IP).
4. Clone the repo, copy `.env.example` to `.env`, fill secrets with long random values.
5. Point a domain at the VM. Configure Caddy or Nginx for HTTPS (Let's Encrypt).
6. `docker compose up -d`. Check `docker compose ps` and `/__ips/healthz` on each service.
7. Run migrations. Create the first admin user and enable MFA.
8. Start in **Learning mode**. Verify events appear in the dashboard.
9. Run the smoke test script (`scripts/smoke_test.sh`, added in slice 0).
10. Take a VM snapshot and a database backup before changing modes.

## 8. Cutover plan for a real site

| Phase | Duration (suggested) | Mode | Exit criteria |
|---|---|---|---|
| 0. Tap | 1 to 3 days | Log-only or Learning | Events recorded, no impact on users |
| 1. Learn | 1 to 2 weeks | Learning | Enough baseline traffic collected; baseline model trained |
| 2. Detect | 1 week | Detect | Analysts reviewed alerts; false positive rate under target |
| 3. Challenge | 1 week | Prevent with challenge-only actions | No legitimate-user complaints |
| 4. Prevent | Ongoing | Prevent | Circuit breaker and rollback tested |

Rollback at any phase: switch mode to Detect (one API call or dashboard toggle), or point DNS or the upstream back to the app directly.

## 9. CI/CD

Pipeline stages: lint and type check, unit tests, build images, integration tests with Compose, dependency and image vulnerability scan, attack-simulation suite against the demo app, push images with version tags, deploy to staging, manual approval, deploy to production.

- Tag images with the Git tag (`v0.N.0`) and the commit SHA.
- Deploy with rolling updates: one replica at a time, wait for `/__ips/readyz`.
- Never deploy a new model and new code in the same step.

## 10. Backup, restore, upgrade

- PostgreSQL: nightly logical dump plus continuous WAL archiving if the data matters. Test a restore monthly.
- Model registry and signed artifacts: copy to object storage or a second disk.
- Config and `.env`: stored in a secrets manager or encrypted backup, not Git.
- Upgrade: backup, deploy to staging, run attack suite, roll out one replica at a time.
- Downgrade: redeploy the previous image tag. Database migrations must be backward compatible for one version.

## 11. Cloud deployment notes

- Any VPS works for v1. Check current provider pricing and free tiers before choosing.
- Managed PostgreSQL and managed Redis reduce operations work if budget allows.
- For Kubernetes later: Deployments for proxy and scoring (with HPA on CPU and request rate), StatefulSet or managed service for stores, Ingress for TLS, NetworkPolicies to isolate the app.

## 12. Pre-go-live checklist

- [ ] TLS valid and auto-renewing
- [ ] Protected app unreachable except through the IPS
- [ ] Admin MFA enabled, default credentials removed
- [ ] Allowlist contains your own admin IPs and monitoring services
- [ ] Fail mode and timeout set and tested
- [ ] Backups run and one restore tested
- [ ] Alerts reach a real person
- [ ] Rollback steps tested
- [ ] Load test passed at expected peak
