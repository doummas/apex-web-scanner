-- Reusable report presentation profiles.  They store no findings or evidence.
CREATE TABLE IF NOT EXISTS report_profiles (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    template TEXT NOT NULL,
    format TEXT NOT NULL,
    sections_json TEXT NOT NULL DEFAULT '[]',
    filters_json TEXT NOT NULL DEFAULT '{}',
    branding_json TEXT NOT NULL DEFAULT '{}',
    include_evidence INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_profiles_updated ON report_profiles(updated_at);
