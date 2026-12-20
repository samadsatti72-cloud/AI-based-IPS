# tests

Run everything with `pytest` (about 12 seconds). Lint with `ruff check .` and `ruff format --check .`.

- `unit/`: masking, client IP, config, store and migrations, normalization, detection, response engine, CLIs.
- `integration/`: the demo app and the proxy in-process, including Prevent mode.
- `data/payloads.py`: the hand-written attack and benign corpus (not a real-world accuracy measure; see docs/22).
- `attack_sim/`: reserved for OWASP ZAP and sqlmap runs against the demo app (later slice).
