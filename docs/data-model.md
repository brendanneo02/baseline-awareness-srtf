# Baseline Data Model

```mermaid
erDiagram
    FINGERPRINTS ||--o{ SCAN_RESULTS : "appears in"
    SCAN_RUNS ||--o{ SCAN_RESULTS : "produces"

    FINGERPRINTS {
        string id PK
        string target
        string endpoint
        string vulnerability_class
        string severity
        string status
    }
    SCAN_RUNS {
        int id PK
        string pipeline_build_id
        string target
        string scanner
        string started_at
    }
    SCAN_RESULTS {
        int id PK
        int scan_run_id FK
        string fingerprint_id FK
        string classification
        string detected_at
    }
```

## Relationships

- A **fingerprint** can appear in many scan results over time, once per scan
  run that checks it.
- A **scan run** produces many scan results, one per fingerprint evaluated and
  one per newly discovered vulnerability.
- Each **scan result** links one scan run to at most one fingerprint and records
  how that finding was classified.