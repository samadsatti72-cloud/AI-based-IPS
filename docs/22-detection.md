# 22 Detection (slice 2): signatures, normalization, features

Implemented in `detection/`. In this slice the detector **labels and scores** every request and stores the evidence. It does not block anything (blocking is slice 4).

## Pipeline

1. **Extract inputs** (`inputs.py`): path, every query parameter (name and value), form fields, JSON string values and keys, plain or multipart bodies as raw text, cookies, and the `User-Agent`, `Referer`, `Origin`, `X-Forwarded-For` headers. Binary bodies (images, PDFs, archives) are skipped.
2. **Normalize** (`normalize.py`): decode percent-encoding (up to 3 layers, counted), HTML entities, full-width Unicode (NFKC), remove control and NUL characters, turn SQL comments (including MySQL `/*!50000...*/`) into spaces, lower-case, collapse whitespace. A whitespace-free copy is kept for rules such as `java<tab>script:`.
3. **Match signatures** (`signatures.py`): 23 rules, listed below.
4. **Combine** (`engine.py`): the score is the strongest matching rule plus up to 10 points for additional distinct rules, capped at 100.
5. **Features** (`features.py`): 22 numeric features, stored per event for ML training in slice 3.

## Labels and scores

| Score | Label | Meaning (matches the ladder in doc 06) |
|---|---|---|
| 0 | `normal` | No rule matched |
| 31 to 60 | `suspicious` | Weak signal, flag only |
| 61 to 100 | `sqli` or `xss` | Attack label = attack type of the strongest rule |

## Rule catalog

| ID | Attack | What it looks for | Weight |
|---|---|---|---|
| SQLI-001 | sqli | boolean tautology (or 1=1, ' or 'a'='a) | 90 |
| SQLI-002 | sqli | empty-string tautology (or ""=") | 90 |
| SQLI-003 | sqli | union select | 95 |
| SQLI-004 | sqli | quote followed by comment terminator | 85 |
| SQLI-005 | sqli | stacked query | 95 |
| SQLI-006 | sqli | time-based probe | 90 |
| SQLI-007 | sqli | database metadata or file access | 90 |
| SQLI-008 | sqli | select ... from (can appear in prose, so low weight) | 40 |
| SQLI-009 | sqli | error/extraction function | 80 |
| SQLI-010 | sqli | numeric comparison after or/and | 70 |
| SQLI-011 | sqli | order by column probe | 60 |
| SQLI-012 | sqli | boolean subquery | 90 |
| SQLI-013 | sqli | subquery inside a SQL function | 85 |
| SQLI-014 | sqli | subquery after or/and | 85 |
| XSS-001 | xss | script tag | 95 |
| XSS-002 | xss | event handler inside a tag | 90 |
| XSS-003 | xss | event handler attribute injection | 85 |
| XSS-004 | xss | javascript: or vbscript: URL | 90 |
| XSS-005 | xss | embedding tag (iframe/object/embed/applet) | 75 |
| XSS-006 | xss | data: HTML URL | 80 |
| XSS-007 | xss | script sink or cookie access | 80 |
| XSS-008 | xss | alert/prompt/confirm proof-of-concept | 60 |
| XSS-009 | xss | svg/math element | 70 |

Weights are starting points. They get tuned in slice 3 against labeled datasets and real traffic.

## Features

`url_length`, `path_depth`, `n_params`, `body_length`, `n_headers`, `n_fields`, `max_value_len`, `total_value_len`, `special_char_ratio`, `digit_ratio`, `entropy`, `sql_keyword_count`, `js_keyword_count`, `quote_count`, `angle_count`, `semicolon_count`, `comment_marker_count`, `raw_percent_count`, `non_ascii_ratio`, `max_decode_depth`, `has_null_byte`, `inspect_truncated`

The names and their order are a contract with the ML pipeline. Do not rename or reorder without a migration.

## Stored per event (schema v2)

`score`, `label`, `signals` (JSON: rule, attack, name, weight, location, evidence), `features` (JSON), `detect_ms`. Evidence is the matched text (max 80 characters, card-like numbers masked). For password-, token-, and cookie-like fields the evidence is replaced by `[MASKED]`, but the rule id and location are kept.

Detection runs on the **raw** values, then masking runs on what is stored. An injection in the password field is therefore detected, but the password is never written to disk.

## Safety properties

- **Fail-open:** any detection exception is logged, counted (`detect_errors`) and the request is forwarded.
- **Bounded cost:** at most 200 fields per request, 8192 characters per value, 3 decode rounds. Tests time every rule against 15 adversarial strings of 20,000 characters (limit 100 ms each).
- **No leakage:** scores and labels are never returned to the client.
- **Kill switch:** `DETECTION_ENABLED=0` turns detection off without a redeploy of code.

## Known limitations (also visible as `xfail` tests)

| Gap | Example | Planned fix |
|---|---|---|
| Keyword tautologies | `1 OR true` | ML layer (slice 3) |
| String inequality tautologies | `' OR 'a' > 'A` | ML layer |
| Concatenation-based probes | `'||(SELECT '')||'` | ML layer |
| HTML injection without script | CSS `@import`, `<meta refresh>`, injected `<form>` | More rules or ML |
| Payload beyond 8192 characters in one value | padding evasion | Inspect head and tail, configurable limit |
| Multipart bodies are scanned as raw text | works for text parts, binary parts are noise | Proper multipart parser |
| Entity-escaped markup is flagged | a user writing `&lt;script&gt;` in a comment | Context-aware rules |
| Prose that looks like SQL | "select one from the list" scores 40 (flag only, never blocked) | Tuning with real traffic |
| Not covered yet | path traversal, command injection, SSRF, XXE | Later slices |

## Test corpus (what the numbers mean)

`tests/data/payloads.py` holds 30 SQLi payloads, 27 XSS payloads, 41 benign values, 3 weak signals, and 6 known evasions. It is hand-written by the same author as the rules, so passing it shows the rules behave as designed. **It is not a measure of accuracy against real attackers.** Accuracy will be measured on public datasets in slice 3.

## Adding or changing a rule

1. Add the rule to `RULES` in `signatures.py` with a unique id and a weight from the table above.
2. Add at least one attack payload to `tests/data/payloads.py` and any benign look-alikes. A test fails if a rule has no payload.
3. Run `pytest`. The adversarial timing tests will catch patterns that backtrack badly.
4. Update this table and the changelog.
