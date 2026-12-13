# 11 Technology Stack

| Layer | Choice | Reason |
|---|---|---|
| Interceptor | Python FastAPI reverse proxy (v1); Nginx + auth_request later | Same language as ML, quick to build |
| ML | Python, scikit-learn, XGBoost, SHAP, pandas | Mature, easy to evaluate |
| Backend API | FastAPI | Async, typed, auto-generated docs |
| Database | PostgreSQL; SQLite for local dev | Reliable and queryable |
| Cache and counters | Redis | Fast sliding-window rate counters |
| Queue | Redis streams (v1) | Simple async pipeline |
| Dashboard | React + Tailwind | Live charts and tables |
| Deployment | Docker Compose | Single-command setup |
| Testing | pytest, Locust, OWASP ZAP | Function, load, and attack tests |

## Folder structure

```
ai-ips/
  RULES.md
  docs/
  interceptor/
  features/
  detection/
  response/
  api/
  db/
  ml/
  dashboard/
  demo_app/
  tests/
  docker-compose.yml
```
