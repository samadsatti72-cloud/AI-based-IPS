# 01 Overview and Scope

## Purpose

AI-IPS is a security layer installed in front of (or alongside) a website or system. It watches traffic and activity, uses machine learning to detect attacks, and automatically takes protective action. It is an intrusion **prevention** system: it acts, not only alerts.

## Scope for v1: web application protection

The system sits as a reverse proxy or middleware in front of a web app and inspects HTTP traffic plus basic network and login behavior. Packet-level network inspection and host-level monitoring are later phases.

## Attacks targeted in v1

- SQL injection (SQLi)
- Cross-site scripting (XSS)
- Brute force and credential stuffing
- Path traversal and command injection
- Application-layer DoS/DDoS (request floods)
- Port scans and reconnaissance (basic)
- Bot and scraper abuse

## Non-goals for v1

Malware analysis, endpoint antivirus, full network packet capture, encrypted-traffic deep inspection beyond what the reverse proxy terminates.

## Stakeholders

| Role | Needs |
|---|---|
| Security administrator | Dashboard, alerts, policy control, ability to override or undo blocks |
| Site owner / developer | Easy install, low latency, few false positives |
| Security analyst | Event details, explainability, labeling tools, reports |
| ML engineer | Dataset management, training, evaluation, model versioning |
| Attacker (threat actor) | In the threat model, including attempts to evade or poison the ML |
