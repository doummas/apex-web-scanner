-- Research engine persistence: candidates, fuzzing, property results, disclosure and CVE records.
-- These tables extend the unified APEX database. Findings remain in `findings`.

CREATE TABLE IF NOT EXISTS research_candidates (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    rule_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    novelty TEXT NOT NULL,
    status TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    asset TEXT,
    title TEXT,
    created_at REAL NOT NULL,
    body_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_research_candidates_scan ON research_candidates(scan_id);

CREATE TABLE IF NOT EXISTS fuzz_runs (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    target TEXT NOT NULL,
    adapter TEXT NOT NULL,
    available INTEGER NOT NULL,
    exit_code INTEGER,
    duration REAL,
    crashes_total INTEGER NOT NULL DEFAULT 0,
    crashes_deduped INTEGER NOT NULL DEFAULT 0,
    stats_json TEXT,
    report_path TEXT,
    note TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS fuzz_crashes (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    path TEXT,
    size INTEGER,
    kind TEXT,
    bucket TEXT,
    security_relevant TEXT,
    dedup_key TEXT,
    minimized_path TEXT,
    stack TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fuzz_crashes_run ON fuzz_crashes(run_id);

CREATE TABLE IF NOT EXISTS regression_tests (
    id TEXT PRIMARY KEY,
    run_id TEXT,
    crash_id TEXT,
    path TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS disclosure_records (
    id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL,
    state TEXT NOT NULL,
    vendor TEXT,
    contact TEXT,
    summary TEXT,
    timeline_json TEXT,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_disclosure_candidate ON disclosure_records(candidate_id);

CREATE TABLE IF NOT EXISTS cve_records (
    id TEXT PRIMARY KEY,
    candidate_id TEXT NOT NULL,
    state TEXT NOT NULL,
    cve_id TEXT,
    cna TEXT,
    requested_at REAL,
    assigned_at REAL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS property_results (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    candidate_id TEXT,
    property_name TEXT NOT NULL,
    status TEXT NOT NULL,
    input_json TEXT,
    seed INTEGER,
    runs INTEGER,
    detail TEXT,
    created_at REAL NOT NULL
);
