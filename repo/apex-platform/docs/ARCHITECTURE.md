# Architecture

## Data flow

```
operator (CLI / API / dashboard)
   |  scope + authorization attestation (mandatory)
   v
scanner.run_scan --> Orchestrator (dependency-ordered async modules, per-module timeout, error isolation, cancel, resume)
   |                      modules: dns, http, tls, ports, crawl, web_checks, js, api, wordpress, source, research
   v
ScanContext  --> ScopedClient (scope check on every request and redirect hop, rate limit, concurrency, per-target budget, emergency stop, audit hook)
   |            --> AssetGraph (typed assets and relations)
   |            --> FindingStore (dedupe by rule|asset|component, evidence merge)
   |            --> TestRun list (executed / not_applicable / blocked / skipped / failed)
   v
verify() policy per rule + central detection-quality gate -> state downgrade only (never upgrades)
   v
research engine (optional): semantic taint + WordPress + fuzzing/property evidence -> RESEARCH_CANDIDATE
   v
store.checkpoint (idempotent rewrite after each module) -> SQLite/SQL database (migrations in apex/migrations)
   v
reporting (json / md / html / sarif / optional pdf)  and  coverage(registry, test runs)
```

## Key components

- `core/scope.py`: Scope (allow/exclude domains and CIDRs, ports, subdomain inheritance, mode, rate and concurrency limits, budget) and AuthorizationProfile. `EMERGENCY` is a process-wide event checked on every request.
- `core/client.py`: the only HTTP path used by network modules. Out-of-scope redirects are not followed; the redirect response is returned instead.
- `core/findings.py`: Finding, Evidence (sha256-sealed, secrets redacted), State (CONFIRMED, POTENTIAL, INFORMATIONAL, RESEARCH_CANDIDATE, RESEARCH_VALIDATED), Severity and Confidence as independent fields, and `verify()` which applies each rule's VerificationPolicy. `verify()` also runs a central detection-quality gate that records evidence independence, kinds, sources, baseline/control context and limitations, and can only downgrade a state. Research states can never become CONFIRMED, and validation requires explicit review and independent evidence.
- `core/baseline.py`: bounded multi-sample response capture, volatile-token normalisation, similarity, content-family comparison, stability and intermediary signals. It supplies context for differential checks and never rewrites retained evidence.
- `review.py`: append-only, instance-scoped analyst dispositions stored in `finding_reviews`. Reviews do not alter verification state or suppress rules globally.
- `core/registry.py` and `catalogue.py`: versioned registry of 143 tests (`catalogue.py` plus `catalogue_ext.py`). `implemented=False` entries are gaps (none at present); coverage divides executed tests by applicable implemented tests.
- `core/orchestrator.py`: runs modules respecting `depends_on` (required) and `optional_deps` (ordering only), writes module status to `scan_modules`, supports cancel and resume of completed modules.
- `intel/`: version parser and range matching, provider clients, correlation with a `complete` flag that is False whenever any provider was unavailable.
- `research/`: Module 39 research engine. `semantic/` builds an IR per language and runs interprocedural taint analysis; `wp_research.py` correlates WordPress handlers, capabilities, nonces and sinks; `fuzzing/` orchestrates installed fuzzers under resource limits; `property.py` runs declared property and differential tests; `disclosure.py` enforces human disclosure and CVE gates; `persistence.py` stores research records. See `RESEARCH_ENGINE.md`.
- `wordpress/`: `detect.py` (signal-based detection and version evidence), `engine.py` (assessment), `phpscan.py` (function-scoped taint analysis with WordPress sanitizer and capability awareness), `agent.py` (allowlisted WP-CLI wrapper and inventory import).
- `web/active.py`: 17 bounded active web checks (NoSQL/LDAP/XPath error-signature differentials, SSTI arithmetic canary, CRLF, Host header, traversal normalisation differential, internal-entity XXE, command-injection arithmetic echo (LAB_ONLY), deserialization signatures, SSRF parameter candidates, upload form review, DOM XSS and postMessage static review, prototype-pollution parameter probe, request-smuggling indicator (LAB_ONLY), stored-XSS canary (LAB_ONLY)).
- `web/api_authz.py`: BOLA, BFLA and sensitive-data checks (need operator-supplied test identities), OpenAPI mass-assignment review, OIDC discovery and SAML metadata review, gRPC reflection probe (needs grpcio), WebSocket Origin handshake.
- `recon/services.py`: read-only live probes for Redis (PING only), MongoDB (hello and a count-only listDatabases), Elasticsearch (GET / and /_cluster/health), UDP DNS/NTP (one datagram each) and segmentation (TCP connect to operator-listed pairs that should be blocked). Each probe calls `scope.check_host` first.
- `artifacts/`: 46 offline reviewers for operator-supplied exports and files (OS, identity, database and firewall config, container, cloud, privacy, IoT/ICS, WordPress, mobile, desktop, AI, blockchain). They never open the network.
- `nuclei_adapter.py`: optional Nuclei integration (see NUCLEI.md).
- `apex/reporting`: one engine over the persisted scan dictionary. `model.py` adds finding detail, provenance, timeline, methodology, section metadata and 21 templates; `narrative.py` produces deterministic evidence-linked narrative; `quality.py` validates reports; `compare.py` compares scans without resolving findings; `pdf.py` and `docx.py` render the validated model; `render.py` produces JSON, Markdown, HTML, SARIF, PDF, CSV and DOCX.
- `api/app.py`: FastAPI; scans run as asyncio tasks in the server process (no external queue). Finding review endpoints are additive and instance-scoped.
- `quality.py`: lab rule-presence evaluation plus instance-level evaluation helpers for hand-labelled components. Neither turns unlabelled findings into ground truth.

## Database

SQLAlchemy Core with plain SQL migration files applied in order and recorded in `schema_migrations`. Tables: users, projects, scopes, scans, scan_modules, assets (primary key scan_id+id), asset_relations, findings, evidence, verification_attempts, test_results, audit_logs, wordpress_installs, intel_cache, reports, integrations, cves, detection_rules, tech_fingerprints, endpoints. Some tables (users, scopes, intel_cache, reports, integrations, cves, detection_rules) exist in the schema but are not populated by current code. SQLite is the tested backend; the migration runner has a PostgreSQL substitution for AUTOINCREMENT that has not been run against PostgreSQL.

## Why these deviations from the specification

- No Celery/Redis/Kubernetes workers: scans run in-process with asyncio. This is simpler and testable, but is not horizontally scalable.
- Dashboard is vanilla JavaScript and SVG (no build step). React, TypeScript and Tailwind were not used.
- HTTP lab apps use Python's standard library to imitate WordPress and Apache behaviours. They are not real WordPress or Apache installations.
