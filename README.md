# AI-IPS: AI-Based Intrusion Prevention System

An AI-powered security layer that sits in front of a web application, detects attacks with a hybrid of signatures and machine learning, and responds automatically with safe, reversible actions.

**Status:** slices 0 to 2 and 4 are built: demo app, reverse proxy, masked request capture, SQLi/XSS detection, and **Prevent mode** (blocking, temporary IP bans, allowlists, circuit breaker). The ML model (slice 3), behavioral detection (5), dashboard (6) and the rest are still to do. Progress is tracked in [docs/13-roadmap.md](docs/13-roadmap.md) and [CHANGELOG.md](CHANGELOG.md).

## Quick start

Requires Python 3.11+ (or Docker).

```bash
# Option A: Docker
docker compose up --build
bash scripts/smoke_test.sh

# Option B: no Docker
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
bash scripts/run_local.sh            # demo app on :8001, interceptor on :8080
EVENTS_CMD="python -m interceptor.events_cli" bash scripts/smoke_test.sh   # in a second terminal

# Run the tests
pytest
```

| URL | What it is |
|---|---|
| http://127.0.0.1:8001 | Demo app, **unprotected** (deliberately vulnerable, localhost only) |
| http://127.0.0.1:8080 | Same app **through the interceptor** (requests are captured) |

Try the attacks. In the default Learning mode they succeed but are labeled; with `MODE=prevent` they are blocked:

```bash
MODE=prevent bash scripts/run_local.sh      # terminal 1 (Docker: see docs/23)
bash scripts/attacks/run_all.sh http://127.0.0.1:8001   # unprotected: SUCCEEDED
bash scripts/attacks/run_all.sh http://127.0.0.1:8080   # protected:   BLOCKED
python -m interceptor.blocks_cli list                   # the attacker is banned
python -m interceptor.blocks_cli unban --all
python -m interceptor.events_cli --attacks
```

View captured events: `python -m interceptor.events_cli --limit 10` (Docker: `docker compose exec proxy python -m interceptor.events_cli`).

## What it does

- Intercepts every HTTP request through a reverse proxy.
- Extracts request and per-client behavior features.
- Scores traffic with signatures, a supervised classifier, a payload model, an anomaly detector, and a behavioral model.
- Responds with a graduated ladder: log, challenge or rate limit, temporary block, longer block, admin alert.
- Learns from analyst feedback with gated retraining, drift monitoring, and one-command rollback.

## v1 targets

SQL injection, XSS, brute force and credential stuffing, path traversal, command injection, application-layer floods, basic scans and recon, bot abuse.

## Operating modes

| Mode | Behavior |
|---|---|
| Learning | Observe and log only (default for the first days) |
| Detect | Alert only |
| Prevent | Enforce automatic actions |

## Documentation

| Doc | Contents |
|---|---|
| [01 Overview and scope](docs/01-overview-and-scope.md) | Purpose, scope, non-goals, stakeholders |
| [02 Requirements](docs/02-requirements.md) | Functional and non-functional requirements |
| [03 Features](docs/03-features.md) | Added features beyond the base idea |
| [04 Architecture](docs/04-architecture.md) | Layers and components |
| [05 ML design](docs/05-ml-design.md) | Models, datasets, robustness, evaluation, lifecycle |
| [06 Response engine](docs/06-response-engine.md) | Response ladder and safety rules |
| [07 Data model](docs/07-data-model.md) | Entities and fields |
| [08 API](docs/08-api.md) | REST endpoints |
| [09 Threat model](docs/09-threat-model.md) | Security of the IPS itself |
| [10 Use cases](docs/10-use-cases.md) | Actors and flows |
| [11 Tech stack](docs/11-tech-stack.md) | Stack and folder structure |
| [12 Test plan](docs/12-test-plan.md) | Test types and targets |
| [13 Roadmap](docs/13-roadmap.md) | Vertical slices with done criteria |
| [14 Risks](docs/14-risks.md) | Risks and mitigations |
| [15 Open questions](docs/15-open-questions.md) | Decisions still needed |
| [16 Deployment](docs/16-deployment.md) | Environments, topologies, load balancer, cutover, CI/CD, backup |
| [17 Performance and scalability](docs/17-performance-and-scalability.md) | Latency budget, optimization, load balancing, benchmarking |
| [18 Reliability and error handling](docs/18-reliability-and-error-handling.md) | Failure modes, breakers, degradation, chaos checklist |
| [19 Observability and operations](docs/19-observability-and-operations.md) | Logs, metrics, alerts, runbooks, SLOs |
| [20 Security hardening](docs/20-security-hardening.md) | Network, proxy, app, container, ML hardening checklist |
| [21 Demo guide](docs/21-demo-guide.md) | Live demo setup, script, troubleshooting, Q&A |
| [22 Detection](docs/22-detection.md) | Signatures, normalization, features, limits (slice 2) |
| [23 Response engine](docs/23-response-engine-implementation.md) | Prevent mode, bans, allowlist, circuit breaker (slice 4) |
| [Diagrams](docs/diagrams.md) | Architecture, flow, sequence, ML pipeline, ER (Mermaid) |

Project build rules live in [RULES.md](RULES.md).

## Legal and ethical use

Run attack simulations only against systems you own or have written permission to test. This project is for defensive security.

## License

MIT (see LICENSE). Change before publishing if you prefer another license.
