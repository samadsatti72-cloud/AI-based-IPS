# Diagrams

All diagrams use Mermaid and render on GitHub.

## 1. System architecture

```mermaid
flowchart TD
    V[Visitors and attackers] --> I[Traffic interceptor]
    I -->|allowed| A[Protected web app]
    I -->|request metadata| F[Feature extraction]
    F --> D[Detection engine<br/>signatures + ML + anomaly + behavior]
    D --> R[Response engine<br/>policy, allowlists, actions]
    R -->|verdict and action| I
    F --> DB[(Data layer)]
    D --> DB
    R --> DB
    DB --> M[Management layer<br/>dashboard, API, reports, notifications]
    T[ML training pipeline offline] -->|new models| DB
    DB -->|labels| T
```

## 2. Request decision flow

```mermaid
flowchart TD
    S([Request arrives]) --> W{Allowlisted?}
    W -- yes --> OK1[Allow and log]
    W -- no --> SC[Score: signatures + ML + client behavior]
    SC --> RS{Risk score}
    RS -- 0 to 60 --> L[Allow, log, raise client risk]
    RS -- 61 to 80 --> C[Rate limit or challenge]
    RS -- 81 to 100 --> B[Block, 15-minute IP ban, alert admin]
    B -.-> G[Guardrails: Learning and Detect only log; circuit breaker falls back to Detect]
```

## 3. Sequence: SQL injection blocked (UC-2)

```mermaid
sequenceDiagram
    participant At as Attacker
    participant In as Interceptor
    participant De as Detection
    participant Re as Response
    participant Ad as Admin
    At->>In: SQL injection request
    In->>De: request metadata
    De->>Re: SQLi, score 94
    Note over Re: check allowlist, store evidence
    Re->>In: block + 15 min IP ban
    In-->>At: 403 Forbidden
    Re->>Ad: alert admin
```

## 4. ML training and deployment pipeline

```mermaid
flowchart LR
    A[Collect and label] --> B[Clean and mask] --> C[Build features] --> D[Train]
    D --> E{Gate passed?<br/>beats live model on fixed benchmarks}
    E -- no, retune --> D
    E -- yes --> F[Register and sign] --> G[Shadow test] --> H[Promote]
    H --> I[Monitor and label]
    I -->|new labels and drift| A
```

## 5. Entity relationships

```mermaid
erDiagram
    CLIENTPROFILE ||--o{ EVENT : sends
    MODEL ||--o{ EVENT : scores
    EVENT ||--o{ BLOCK : triggers
    EVENT ||--o{ LABEL : reviewed
    EVENT }o--o{ ALERT : groupedInto
    USER ||--o{ LABEL : writes
    USER ||--o{ BLOCK : "lifts or adds"
    EVENT {
        string id
        datetime timestamp
        string masked_payload
        json features
        float score
        string predicted_label
        string action_taken
    }
    CLIENTPROFILE {
        string ip
        int risk_score
        string country
    }
    MODEL {
        string version
        json metrics
        string status
    }
    BLOCK {
        string target
        datetime expires_at
        string status
    }
    LABEL {
        string verdict
        string attack_type
    }
    ALERT {
        string severity
        string status
    }
    USER {
        string email
        string role
        bool mfa_enabled
    }
```
