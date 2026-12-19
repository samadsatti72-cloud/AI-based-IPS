# AI-IPS: AI-Based Intrusion Prevention System

An AI-powered security layer that sits in front of a web application, detects attacks with a hybrid of signatures and machine learning, and responds automatically with safe, reversible actions.

**Status:** design phase. All documentation is complete; implementation has not started. Code is built in small vertical slices (see [docs/13-roadmap.md](docs/13-roadmap.md)).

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
| [Diagrams](docs/diagrams.md) | Architecture, flow, sequence, ML pipeline, ER (Mermaid) |

Project build rules live in [RULES.md](RULES.md).

## Legal and ethical use

Run attack simulations only against systems you own or have written permission to test. This project is for defensive security.

## License

MIT (see LICENSE). Change before publishing if you prefer another license.
