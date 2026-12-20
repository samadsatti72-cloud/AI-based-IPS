# demo_app

Deliberately vulnerable shop used as the protected target in demos and tests: SQL injection in `/search` and `/login`, reflected XSS in `/search`, and `/api/echo` for test helpers.

Run: `python -m demo_app` (binds to localhost only; set `DEMO_APP_ALLOW_REMOTE=1` inside an isolated Docker network). **Never expose it to the internet.**
