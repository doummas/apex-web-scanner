-- Analyst review dispositions are append-only and instance-scoped.
-- A disposition never changes verification state and never globally suppresses a rule.
CREATE TABLE IF NOT EXISTS finding_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    disposition TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT 'instance',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_finding ON finding_reviews(scan_id, finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_scan ON finding_reviews(scan_id);
