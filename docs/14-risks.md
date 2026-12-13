# 14 Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| High false positives lock out real users | Lost trust | Learning and Detect modes first, challenge step, easy unblock |
| Datasets do not match the real site | Poor accuracy | Collect site-specific traffic, retrain, anomaly layer |
| Latency too high | Slow site | Fast path with signatures plus a light model, async deep analysis |
| ML evasion | Missed attacks | Hybrid detection, adversarial tests |
| Scope too big | Never finished | Strict slice-based roadmap, v1 limited to web layer |
| Single point of failure | Site outage | Fail-open default, health checks |
