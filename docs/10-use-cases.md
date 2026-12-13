# 10 Use Cases

| ID | Use case | Actor |
|---|---|---|
| UC-1 | Monitor live traffic | Admin |
| UC-2 | Detect and block SQL injection automatically | System |
| UC-3 | Detect brute-force login and lock source | System |
| UC-4 | Review alert and mark false positive | Analyst |
| UC-5 | Unblock a client | Admin |
| UC-6 | Change policy or mode | Admin |
| UC-7 | Retrain and promote a model | ML engineer |
| UC-8 | Receive incident notification | Admin |
| UC-9 | Generate security report | Admin |

## Example flow (UC-2)

A request arrives. The interceptor sends metadata to the detection engine. Signature and ML layers both flag SQLi with score 94. The response engine checks the allowlist (not listed), blocks the request with 403, adds a 15-minute IP block, stores evidence, and notifies the admin. See the sequence diagram in [diagrams.md](diagrams.md).
