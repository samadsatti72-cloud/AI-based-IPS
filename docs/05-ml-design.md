# 05 Machine Learning Design

## Layered ensemble

| Layer | Technique | Purpose |
|---|---|---|
| 1. Signatures | Regex and rule sets (OWASP-style) | Fast, certain detection of known patterns |
| 2. Supervised classifier | Random Forest or XGBoost | Classify request as normal or attack type |
| 3. Payload model | Character n-gram TF-IDF + linear model (or small CNN) | Catch obfuscated SQLi and XSS |
| 4. Anomaly detector | Isolation Forest or autoencoder on this site's normal traffic | Flag unknown behavior |
| 5. Behavioral model | Per-client sliding-window features | Brute force, floods, scraping |

Final score is a weighted combination, with weights tuned and validated on held-out data.

## Datasets

- CSIC 2010 HTTP dataset (web attacks)
- CIC-IDS2017 / CSE-CIC-IDS2018 (DoS, brute force, port scan, botnet)
- UNSW-NB15 (broader network attacks)
- Own site's traffic collected in Learning mode
- Self-generated attack traffic from authorized tools (OWASP ZAP, sqlmap) against a test copy only

Check each dataset's license and download terms before use. Raw data stays out of Git (see `.gitignore`).

## Features (examples)

- Request: method, URL length, parameter count, special character ratio, Shannon entropy, SQL/JS keyword counts, encoding depth, header count, user-agent class.
- Behavior (per client, per window): requests per minute, distinct paths, 4xx/5xx ratio, failed logins, inter-request timing variance, session length.

## Making the ML robust

| Risk | Mitigation |
|---|---|
| Overfitting to old datasets | Cross-validation, time-based splits, cross-dataset testing |
| Imbalanced classes | SMOTE or class weights; evaluate with precision, recall, F1, PR-AUC |
| Concept drift | Monitor feature and score distributions (PSI, KS test); scheduled retraining |
| Data poisoning | Reviewed labels only; per-client contribution caps; outlier filtering; signed datasets |
| Evasion attacks | Obfuscated and mutated payloads in training; adversarial test suite; signatures as backstop |
| False positives | Per-attack thresholds, allowlists, challenge before hard block |
| Black-box decisions | SHAP feature contributions shown with every alert |

## Evaluation

Metrics: precision, recall, F1, false positive rate, PR-AUC, per-class confusion matrix, inference latency. A candidate must pass these gates to replace the live model.

## Model lifecycle

Train, evaluate, register (versioned and signed), shadow-test on live traffic, promote, monitor. Rollback to the previous version is one command.
