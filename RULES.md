# RULES.md: Build Rules for AI-IPS

This file is read before every build step. It locks the stack, structure, and constraints.

## 1. Stack (locked for v1)

- Language: Python 3.11+ (backend, ML), TypeScript (dashboard)
- API and proxy: FastAPI
- ML: scikit-learn, XGBoost, SHAP, pandas
- Storage: PostgreSQL (SQLite for local dev), Redis (counters, queue)
- Dashboard: React + Tailwind
- Packaging: Docker Compose
- Tests: pytest, Locust, OWASP ZAP (test copy only)

Changing any of the above requires an update to this file first.

## 2. Folder structure

```
interceptor/   reverse proxy and request capture
features/      feature extraction
detection/     signatures and ML inference
response/      policy, actions, allowlists
api/           REST API and auth
db/            models and migrations
ml/            datasets, training, evaluation, registry
dashboard/     React UI
demo_app/      deliberately vulnerable test app (never deployed publicly)
tests/         unit, integration, attack_sim
docs/          design documents
```

## 3. Working rules (vibe-coding discipline)

1. **Lock rules first.** Stack, structure, and constraints live in this file before any feature is generated.
2. **Build in small slices.** One complete user flow per slice. Test it immediately. Commit a working checkpoint to Git after each slice.
3. **Protect boundaries.** UI, business logic, and database access stay in separate layers. Never expose secrets. Never skip server-side validation.
4. **Debug with evidence.** Provide exact stack traces, logs, and reproduction steps. Find the root cause before applying a fix.
5. **Prevent bloat.** Limit each edit to the relevant files. Periodically remove unused imports, mock data, and dead functions.

## 4. Security constraints

- No secrets in code, logs, or Git. Use environment variables and `.env` (git-ignored).
- Parameterized queries only. Validate all input server-side.
- Mask passwords, tokens, and card-like numbers before logging or training.
- Default fail-open on IPS failure; fail-closed is an explicit setting.
- All blocks expire by default and are reversible.
- Prevent mode is opt-in. Default mode is Learning.
- Model artifacts are signed and verified at load.
- Passwords hashed (argon2 or bcrypt). Admin accounts support MFA.

## 5. Code constraints

- Type hints on all Python functions. Lint and format with ruff (`ruff check .` and `ruff format .`).
- Each module has unit tests before the slice is marked done.
- No new dependency without a one-line justification in the PR or commit message.
- Public functions have docstrings that state inputs, outputs, and failure behavior.

## 6. Git conventions

- Branch per slice: `slice-N-short-name`.
- Commit messages: `slice N: what changed`.
- Tag a release after each completed slice: `v0.N.0`.
- `main` always runs via `docker compose up`.

## 7. Definition of done (per slice)

- Feature works end to end on the demo app.
- Unit and integration tests pass.
- Docs updated if behavior changed.
- No leftover debug code or unused imports.
- Committed and tagged.
