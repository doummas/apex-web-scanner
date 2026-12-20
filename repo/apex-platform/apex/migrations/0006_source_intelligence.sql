-- Native source-code intelligence inventory and lineage snapshots.
-- Findings remain in the shared findings and evidence tables.
CREATE TABLE IF NOT EXISTS source_projects (
    id TEXT PRIMARY KEY,
    root_path TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    last_snapshot_id TEXT
);
CREATE TABLE IF NOT EXISTS source_snapshots (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES source_projects(id) ON DELETE CASCADE,
    scan_id TEXT REFERENCES scans(id) ON DELETE SET NULL,
    parent_snapshot_id TEXT,
    trigger TEXT NOT NULL DEFAULT 'scan',
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    summary_json TEXT NOT NULL DEFAULT '{}',
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_source_snapshots_project ON source_snapshots(project_id, created_at);
CREATE INDEX IF NOT EXISTS idx_source_snapshots_scan ON source_snapshots(scan_id);
CREATE TABLE IF NOT EXISTS source_files (
    snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    language TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    lines INTEGER NOT NULL,
    parse_status TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (snapshot_id, path)
);
CREATE INDEX IF NOT EXISTS idx_source_files_sha ON source_files(sha256);
