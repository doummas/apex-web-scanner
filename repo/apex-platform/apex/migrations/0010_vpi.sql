-- Vulnerability Pattern Intelligence (VPI). Additive only.
-- All rows carry tenant_id. The default operator deployment uses 'default'.
CREATE TABLE IF NOT EXISTS vpi_sources (
    id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    base_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    official_api INTEGER NOT NULL DEFAULT 0,
    terms_url TEXT NOT NULL DEFAULT '',
    license TEXT NOT NULL DEFAULT '',
    attribution TEXT NOT NULL DEFAULT '',
    config_json TEXT NOT NULL DEFAULT '{}',
    last_ingested_at REAL,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS idx_vpi_sources_tenant ON vpi_sources(tenant_id);

CREATE TABLE IF NOT EXISTS vpi_reports (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    source_id TEXT NOT NULL,
    external_id TEXT NOT NULL,
    cve_id TEXT,
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    disclosure_date TEXT,
    cwe_json TEXT NOT NULL DEFAULT '[]',
    products_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    raw_json TEXT NOT NULL DEFAULT '{}',
    normalized_json TEXT NOT NULL DEFAULT '{}',
    pattern_id TEXT,
    confidence TEXT NOT NULL DEFAULT 'low',
    fact_status TEXT NOT NULL DEFAULT 'reported_summary_unverified',
    evidence_level TEXT NOT NULL DEFAULT 'potential_pattern',
    processing_status TEXT NOT NULL DEFAULT 'discovered',
    synthetic INTEGER NOT NULL DEFAULT 0,
    ingested_at REAL NOT NULL,
    normalized_at REAL,
    UNIQUE (tenant_id, source_id, external_id)
);
CREATE INDEX IF NOT EXISTS idx_vpi_reports_tenant ON vpi_reports(tenant_id, ingested_at);
CREATE INDEX IF NOT EXISTS idx_vpi_reports_pattern ON vpi_reports(pattern_id);
CREATE INDEX IF NOT EXISTS idx_vpi_reports_cve ON vpi_reports(cve_id);

CREATE TABLE IF NOT EXISTS vpi_patterns (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    signature TEXT NOT NULL,
    name TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    root_cause_family TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    affected_component TEXT NOT NULL DEFAULT '',
    trust_boundary TEXT NOT NULL DEFAULT '',
    input_source TEXT NOT NULL DEFAULT '',
    validation_weakness TEXT NOT NULL DEFAULT '',
    authorization_context TEXT NOT NULL DEFAULT '',
    required_conditions_json TEXT NOT NULL DEFAULT '[]',
    impact TEXT NOT NULL DEFAULT '',
    remediation_pattern TEXT NOT NULL DEFAULT '',
    detection_opportunity TEXT NOT NULL DEFAULT '',
    false_positive_conditions_json TEXT NOT NULL DEFAULT '[]',
    engine TEXT NOT NULL DEFAULT '',
    detector TEXT NOT NULL DEFAULT '',
    evidence_level TEXT NOT NULL DEFAULT 'potential_pattern',
    confidence TEXT NOT NULL DEFAULT 'low',
    report_count INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    UNIQUE (tenant_id, signature)
);
CREATE INDEX IF NOT EXISTS idx_vpi_patterns_tenant ON vpi_patterns(tenant_id);

CREATE TABLE IF NOT EXISTS vpi_relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    src_type TEXT NOT NULL,
    src_id TEXT NOT NULL,
    rel TEXT NOT NULL,
    dst_type TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE (tenant_id, src_type, src_id, rel, dst_type, dst_id)
);
CREATE INDEX IF NOT EXISTS idx_vpi_rel_src ON vpi_relationships(tenant_id, src_type, src_id);
CREATE INDEX IF NOT EXISTS idx_vpi_rel_dst ON vpi_relationships(tenant_id, dst_type, dst_id);

CREATE TABLE IF NOT EXISTS vpi_rule_proposals (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    pattern_id TEXT,
    rule_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'proposed',
    engine TEXT NOT NULL,
    detector TEXT NOT NULL,
    rule_json TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    source_refs_json TEXT NOT NULL DEFAULT '[]',
    generated_by TEXT NOT NULL DEFAULT 'deterministic-template',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vpi_proposals_tenant ON vpi_rule_proposals(tenant_id, status);

CREATE TABLE IF NOT EXISTS vpi_rule_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_id TEXT NOT NULL,
    version TEXT NOT NULL,
    proposal_id TEXT,
    status TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    rule_json TEXT NOT NULL,
    approved_by TEXT,
    approved_at REAL,
    review_note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE (tenant_id, rule_id, version)
);
CREATE INDEX IF NOT EXISTS idx_vpi_rule_versions_active ON vpi_rule_versions(tenant_id, active, rule_id);

CREATE TABLE IF NOT EXISTS vpi_rule_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    proposal_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vpi_reviews_proposal ON vpi_rule_reviews(tenant_id, proposal_id);

CREATE TABLE IF NOT EXISTS vpi_rule_tests (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    proposal_id TEXT,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL DEFAULT '',
    suite TEXT NOT NULL DEFAULT 'embedded',
    positive_total INTEGER NOT NULL DEFAULT 0,
    negative_total INTEGER NOT NULL DEFAULT 0,
    true_positive INTEGER NOT NULL DEFAULT 0,
    false_negative INTEGER NOT NULL DEFAULT 0,
    false_positive INTEGER NOT NULL DEFAULT 0,
    true_negative INTEGER NOT NULL DEFAULT 0,
    tpr REAL NOT NULL DEFAULT 0,
    fpr REAL NOT NULL DEFAULT 0,
    fnr REAL NOT NULL DEFAULT 0,
    detection_latency_ms REAL NOT NULL DEFAULT 0,
    evidence_completeness REAL NOT NULL DEFAULT 0,
    execution_cost_ms REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'unknown',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vpi_rule_tests_rule ON vpi_rule_tests(tenant_id, rule_id);

CREATE TABLE IF NOT EXISTS vpi_pipeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    stage TEXT NOT NULL,
    subject_type TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    actor TEXT NOT NULL DEFAULT 'system',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vpi_events_tenant ON vpi_pipeline_events(tenant_id, created_at);

CREATE TABLE IF NOT EXISTS vpi_rule_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    scan_id TEXT,
    target TEXT NOT NULL DEFAULT '',
    findings INTEGER NOT NULL DEFAULT 0,
    cases_total INTEGER NOT NULL DEFAULT 0,
    duration_ms REAL NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'executed',
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vpi_rule_runs_rule ON vpi_rule_runs(tenant_id, rule_id);

CREATE TABLE IF NOT EXISTS vpi_finding_links (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id TEXT NOT NULL DEFAULT 'default',
    scan_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL DEFAULT '',
    pattern_id TEXT,
    evidence_sha256 TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    UNIQUE (tenant_id, scan_id, finding_id, rule_id)
);

-- Seed the source catalogue. Disabled sources stay disabled until an operator
-- configures credentials or terms acceptance. No network call happens here.
INSERT OR IGNORE INTO vpi_sources(id,name,kind,base_url,enabled,official_api,terms_url,license,attribution,config_json,tenant_id,created_at,updated_at) VALUES
('nvd','NVD CVE API 2.0','cve','https://services.nvd.nist.gov/rest/json/cves/2.0',1,1,'https://nvd.nist.gov/developers/terms-of-use','Public domain (NVD data)','NVD / NIST','{}','default',0,0),
('cisa-kev','CISA Known Exploited Vulnerabilities','kev','https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',1,1,'https://www.cisa.gov/known-exploited-vulnerabilities-catalog','Public domain (US Government)','CISA','{}','default',0,0),
('osv','OSV.dev vulnerability API','osv','https://api.osv.dev/v1/query',1,1,'https://google.github.io/osv.dev/faq/','OSV data licenses vary by ecosystem','OSV.dev','{}','default',0,0),
('github-advisories','GitHub Global Security Advisories','github_advisory','https://api.github.com/advisories',1,1,'https://docs.github.com/en/site-policy/github-terms/github-terms-of-service','GitHub Advisory Database licenses vary','GitHub, Inc.','{}','default',0,0),
('hackerone','HackerOne Hacktivity (official API)','hackerone','https://api.hackerone.com/v1/hackers/hacktivity',0,1,'https://www.hackerone.com/terms','HackerOne terms, public disclosed reports only','HackerOne reporters and programs','{}','default',0,0),
('cert-cc','CERT/CC Vulnerability Notes (Atom)','cert_rss','https://www.kb.cert.org/vuls/atomfeed/',1,1,'https://www.kb.cert.org/vuls/','Public advisory feed, retain attribution','CERT/CC','{}','default',0,0),
('research-rss','Public security research feeds (operator configured)','research_rss','',0,1,'','Respect each feed license and robots policy','Original publishers','{}','default',0,0),
('vendor-rss','Vendor security advisories (operator configured Atom/RSS feeds)','vendor_rss','',0,1,'','Respect each vendor advisory licence','Original vendors','{}','default',0,0),
('sample','Synthetic VPI research sample (offline)','sample','',1,1,'','Synthetic test data (CC0)','APEX test fixtures','{}','default',0,0);
