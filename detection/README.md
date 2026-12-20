# detection

Turns a request into a score, a label, signals, and features (slice 2). No dependency on `interceptor/`.

Pipeline: `inputs.py` (where attacks hide) → `normalize.py` (decode, unify) → `signatures.py` (23 rules) → `features.py` (22 numeric features) → `engine.py` (`Detector`).

Details, rule catalog, and known gaps: docs/22-detection.md.
