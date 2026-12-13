# 08 API Outline (v1)

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/v1/auth/login | Admin login |
| GET | /api/v1/events | Search and filter events |
| GET | /api/v1/events/{id} | Event detail with explanation |
| POST | /api/v1/events/{id}/label | Analyst feedback |
| GET | /api/v1/blocks | List active blocks |
| POST | /api/v1/blocks | Manual block |
| DELETE | /api/v1/blocks/{id} | Unblock |
| GET, PUT | /api/v1/policy | View and change policy and mode |
| GET, POST | /api/v1/allowlist | Manage allowlist |
| GET | /api/v1/models | Model registry |
| POST | /api/v1/models/train | Start retraining |
| POST | /api/v1/models/{id}/promote | Promote a model |
| POST | /api/v1/models/{id}/rollback | Roll back |
| GET | /api/v1/stats | Dashboard statistics |
| GET | /api/v1/reports | Generated reports |
| POST | /internal/v1/score | Internal scoring call used by the interceptor (not exposed publicly) |

All admin endpoints require authentication and role checks. Inputs are validated server-side.
