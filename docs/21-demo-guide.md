# 21 Live Demo Guide

Goal: show, live, the same attacks succeeding against an unprotected app and being stopped by AI-IPS.

**Safety:** attack only systems you own. Keep the demo on an isolated Docker network. Do not expose the vulnerable app to the internet except through the IPS, and never invite others to attack your demo.

## 1. Requirements

Demo needs roadmap slices 0 to 6. Steps 9 and 10 below need slices 7 and 8 (retraining, rollback, circuit breaker). If those slices are not done, skip those steps.

## 2. Demo environment

```
Laptop (Docker Compose, isolated network)
  vulnerable-app      :8001   UNPROTECTED (direct)
  ai-ips-proxy        :8080   PROTECTED (forwards to the same app)
  scoring, api, redis, postgres
  dashboard           :3000
  attacker            container with sqlmap, ZAP, wrk, Locust, and the scripts in scripts/attacks/
```

Target app: OWASP Juice Shop or DVWA (deliberately vulnerable), or the `demo_app` from slice 0.

Optional public version: one cloud VM with two subdomains (`vulnerable.` and `protected.`), HTTPS through Caddy, dashboard behind login. Attacks come only from your machine.

## 3. Screen layout

| Pane | Content |
|---|---|
| Left | Attacker terminal (large font) |
| Middle | Browser, two tabs: `:8001` unprotected, `:8080` protected |
| Right | AI-IPS dashboard: live events, attack type, score, explanation, active blocks, counters |

Dashboard widgets that help an audience: live requests per second, allowed vs blocked counter, attacks by type, active blocks list, current mode badge, degradation level.

## 4. Preparation checklist (day before)

- [ ] `docker compose up -d` works from a clean state; images pulled and cached (no internet needed).
- [ ] Database seeded with historical events (`scripts/seed_demo_data.sh`).
- [ ] Model trained and registered, metrics recorded.
- [ ] Mode set to Learning at start.
- [ ] Your own IP and the presenter machine are in the allowlist, except for the allowlist demo step (use a second IP or container for the attacker).
- [ ] Attack scripts tested; each prints a clear PASS/BLOCKED result.
- [ ] Reset script tested: `scripts/reset_demo.sh` returns to clean state in under a minute.
- [ ] Backup video of the full run recorded.
- [ ] Slides with architecture and numbers ready.
- [ ] Phone hotspot and a second laptop as fallback.
- [ ] Notifications and OS popups disabled; font sizes increased.

## 5. Script (about 10 to 12 minutes)

Each step lists the action, the expected result, and what to say.

### Step 1: Normal traffic (1 min)
- Action: browse both sites; run `scripts/demo_normal_traffic.sh` (a small Locust run).
- Expect: dashboard shows green allowed requests, low scores.
- Say: "This is normal traffic. The system learns what normal looks like."

### Step 2: Attack the unprotected app (2 min)
- Action: run `scripts/attacks/sqli_login.sh http://localhost:8001` (login bypass using a classic tautology in the login form) and `scripts/attacks/xss_probe.sh http://localhost:8001` (reflected script payload in a form field).
- Expect: login bypass succeeds; the script payload is reflected and runs in the browser.
- Say: "Without protection, both attacks work."

### Step 3: Detect mode (2 min)
- Action: run the interceptor in Detect mode (restart with `MODE=detect`; the dashboard toggle arrives in slice 6). Run `bash scripts/attacks/run_all.sh http://127.0.0.1:8080`.
- Expect: attacks still reach the app, but alerts appear with attack type, score, and top contributing features.
- Say: "In Detect mode the system alerts and explains, but does not block."

### Step 4: Prevent mode (2 min)
- Action: restart with `MODE=prevent` (Docker: `docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build`). Run the same attack scripts again against `:8080`. Show `python -m interceptor.blocks_cli list`.
- Expect: terminal prints `403 Forbidden`; dashboard shows the block, a 15-minute IP ban, and counters increasing.
- Say: "Now the same attack is stopped automatically, and the evidence is stored."

### Step 5: Automated scanner (1 min)
- Action: `sqlmap -u "http://localhost:8080/<vulnerable-search-url>?q=test" --batch --level=1` (run only against your demo app).
- Expect: sqlmap is blocked within the first few requests and then banned.
- Say: "Automated tools are recognized by both payload and behavior."

### Step 6: Brute force (1 min)
- Action: `scripts/attacks/bruteforce_login.sh http://localhost:8080` (loop of wrong passwords against the login route).
- Expect: after several failures, responses become 429 (rate limit) and then 403 (block).
- Say: "Behavioral detection catches attacks that look valid one request at a time."

### Step 7: Request flood (1 min)
- Action: `wrk -t4 -c100 -d20s http://localhost:8080/` from the attacker container.
- Expect: the flood is rate limited and then blocked; the dashboard shows the spike; the protected site stays responsive for a normal browser session using another IP.
- Say: "The IPS absorbs the flood so the application does not have to."

### Step 8: Human control (1 min)
- Action: `python -m interceptor.blocks_cli unban --all` (dashboard button arrives in slice 6); then show an allowlisted address passing the same attack (`ALLOWLIST_IPS`). Labeling false positives arrives in slice 7.
- Expect: block disappears; label is recorded; allowlisted client passes.
- Say: "Every automatic action is reversible. Analysts stay in control."

### Step 9: ML lifecycle (1 min, needs slice 7)
- Action: open the model page; show metrics; trigger retraining with the new label; show the evaluation gate; roll back with one click or command.
- Say: "A new model only goes live if it beats the current one on fixed benchmarks, and rollback is one command."

### Step 10: Resilience (1 min, needs slice 8)
- Action: `docker compose stop scoring` while browsing the protected site.
- Expect: site keeps working (fail-open), dashboard shows degradation level change and an alert.
- Action: `docker compose start scoring`; level returns to normal.
- Say: "If the security layer fails, the website does not."

### Step 11: Results slide (1 min)
Show real measured numbers: recall, false positive rate, confusion matrix per attack type, p95 added latency, throughput. Use only numbers from `docs/benchmarks/`.

## 6. Scripts to create (slice 0 onward)

| Script | Purpose |
|---|---|
| `scripts/demo.sh` | Menu to run each step in order |
| `scripts/reset_demo.sh` | Stop, wipe state, reseed, start in Learning mode |
| `scripts/seed_demo_data.sh` | Load historical events and a baseline model |
| `scripts/demo_normal_traffic.sh` | Locust normal traffic profile |
| `scripts/attacks/sqli_login.sh` | SQL injection login bypass against a target URL (**built**) |
| `scripts/attacks/sqli_union.sh` | UNION-based data leak via search (**built**) |
| `scripts/attacks/run_all.sh` | Runs every built attack script against one target (**built**) |
| `scripts/attacks/xss_probe.sh` | Reflected XSS probe (**built**) |
| `scripts/attacks/path_traversal.sh` | Path traversal probe |
| `scripts/attacks/bruteforce_login.sh` | Wrong-password loop |
| `scripts/attacks/flood.sh` | Wrapper around wrk or hey |
| `scripts/smoke_test.sh` | Quick health check of all services |

Each attack script takes the target URL as an argument, refuses to run against non-local addresses unless `--i-own-this-target` is passed, and prints a clear result line (`SUCCEEDED`, `BLOCKED`, or `RATE-LIMITED`).

## 7. Expected results table (fill in after testing)

| Attack | Unprotected `:8001` | Detect `:8080` | Prevent `:8080` |
|---|---|---|---|
| SQLi login bypass | Succeeds | Alert, passes | 403 and IP ban |
| Reflected XSS | Runs | Alert, passes | 403 |
| Path traversal | Reads file | Alert, passes | 403 |
| sqlmap scan | Extracts data | Alerts | Blocked early |
| Brute force | Guesses allowed | Alerts | 429, then 403 |
| Request flood | App slows | Alerts | Rate limited, then blocked |

## 8. Troubleshooting during the demo

| Symptom | Likely cause | Fix |
|---|---|---|
| Attack not blocked in Prevent mode | Mode not applied, or IP allowlisted | Check mode badge; remove IP from allowlist |
| Everything blocked | Threshold too low or bad model | Switch to Detect; roll back model |
| Dashboard empty | Event writer or database issue | Check `docker compose logs api`; run seed script |
| High latency | Heavy model enabled or small machine | Disable explanations for the demo; close other apps |
| Can't reach `:8080` | Proxy not ready | `curl /__ips/readyz`; restart proxy |
| Attacker IP shows as the Docker gateway | Real client IP not passed | Check `TRUSTED_PROXIES` and network mode |

## 9. Backup plan

1. Switch to the recorded video at the failing step and continue the narration.
2. Show the dashboard with seeded data to prove the results.
3. Run `scripts/reset_demo.sh` in the background and retry once.
4. Do not debug live in front of the audience.

## 10. Likely questions and short answers

| Question | Answer |
|---|---|
| How is this different from a traditional WAF? | Signatures catch known patterns; ML and behavior models catch variants and unknown patterns; feedback improves it over time. Both layers run together. |
| What about false positives? | Learning and Detect modes first, allowlists, challenge before block, expiring blocks, one-click unblock, analyst labels feed retraining. |
| Can attackers fool the ML? | Possibly, which is why signatures remain as a backstop, the test suite includes evasion samples, and models are retrained and gated. |
| What if the IPS goes down? | Fail-open by default; fail-closed is configurable per route. |
| What is the performance cost? | Report the measured p95 added latency from `docs/benchmarks/`. |
| Does it need internet access? | No. Everything runs locally; optional feeds (threat intel, GeoIP) are extras. |
| How does it scale? | Stateless proxies behind a load balancer with shared Redis (see docs/17). |

## 11. Success criteria for the demo

- Every attack in the table is shown succeeding unprotected and blocked in Prevent mode.
- Dashboard updates live within about a second of each attack.
- At least one block is reversed by the presenter to show human control.
- Measured numbers on the final slide match the benchmark files.
