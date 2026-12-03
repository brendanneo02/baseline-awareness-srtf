-- Vulnerability baseline schema v1

CREATE TABLE IF NOT EXISTS fingerprints (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    severity TEXT NOT NULL,
    payload TEXT NOT NULL,
    detection_type TEXT NOT NULL,
    detection_value TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    source_scanner TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pipeline_build_id TEXT,
    target TEXT NOT NULL,
    scanner TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    scenario_label TEXT,
    duration_ms REAL
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_run_id INTEGER NOT NULL REFERENCES scan_runs(id),
    fingerprint_id TEXT,
    classification TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    raw_evidence TEXT
);

CREATE INDEX IF NOT EXISTS idx_fingerprints_target
    ON fingerprints(target);
CREATE INDEX IF NOT EXISTS idx_fingerprints_status
    ON fingerprints(status);
CREATE INDEX IF NOT EXISTS idx_scan_results_run
    ON scan_results(scan_run_id);