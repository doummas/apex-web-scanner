-- Scan-as-code foundation. Additive only: no existing table is altered or dropped.
-- Reproducibility manifest, one per scan (cascades only when the scan itself is purged by retention).
CREATE TABLE IF NOT EXISTS scan_manifests (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    config_hash TEXT NOT NULL,
    manifest_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_manifests_hash ON scan_manifests(config_hash);
-- Saved configurations are append-only: a new version is a new row.
CREATE TABLE IF NOT EXISTS saved_configs (
    id TEXT NOT NULL,
    version TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    level TEXT,
    owner TEXT NOT NULL DEFAULT '',
    document_json TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    created_at REAL NOT NULL,
    PRIMARY KEY (id, version)
);
-- Persistent run control state (pause/resume/throttle) so the backend, not the browser, owns it.
CREATE TABLE IF NOT EXISTS scan_control (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    state TEXT NOT NULL DEFAULT 'running',
    rps REAL,
    updated_at REAL NOT NULL
)
