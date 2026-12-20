CREATE TABLE cves (id TEXT PRIMARY KEY, scan_id TEXT, summary TEXT, cvss REAL, cvss_vector TEXT, epss REAL, in_kev INTEGER DEFAULT 0, published TEXT, modified TEXT, source TEXT NOT NULL, data_json TEXT NOT NULL DEFAULT '{}');
CREATE TABLE detection_rules (id TEXT PRIMARY KEY, version TEXT NOT NULL, domain TEXT NOT NULL, data_json TEXT NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE tech_fingerprints (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE, asset TEXT NOT NULL, product TEXT NOT NULL, version TEXT, version_status TEXT NOT NULL, confidence TEXT NOT NULL, evidence_json TEXT NOT NULL);
CREATE INDEX ix_tech_scan ON tech_fingerprints(scan_id);
CREATE TABLE endpoints (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE, url TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET', kind TEXT NOT NULL DEFAULT 'page', params_json TEXT NOT NULL DEFAULT '[]', status INTEGER, source TEXT);
CREATE INDEX ix_endpoints_scan ON endpoints(scan_id);
