# Release notes: APEX 0.12.0

Scan-as-code release. This upgrades the existing scanner, API, CLI and dashboard; it adds no separate application. Detail: [SCAN_AS_CODE.md](SCAN_AS_CODE.md), [FEATURE_AUDIT.md](FEATURE_AUDIT.md), [UPGRADE_0.12.md](UPGRADE_0.12.md).

## Added

- Versioned `apex.scan/v1` YAML/JSON configuration with JSON Schema, hardened loader, `apex init`, `apex config validate|explain|schema|presets|save`.
- Layered inheritance that can narrow but never widen the parent authorization ceiling, with every violation reported.
- Fourteen named policies derived from the real module and rule registry, plus the older profile names.
- Central target controls enforced in Scope and the single HTTP client: URL include/exclude, path prefixes, methods, never-submit.
- Dry-run planner (`apex scan --plan`, `--explain`, API, dashboard) that sends no network traffic, verified by test.
- Per-scan reproducibility manifest with rule fingerprints and drift verification.
- Time windows and blackouts at launch, duration budgets, and pause/resume/throttle that work across processes.
- Dashboard: scan builder, Module Control Centre with status classes, runtime availability and typed settings forms, live run controls, manifest tab.
- 40 new automated tests (36 Python covering the resolver, planner, controls, API, CLI and migration; 4 browser checks in dark and light themes).

## Verified

Full Python suite: 396 passed, 7 skipped (see the final report for the exact run). Browser specs: 4 new and the 7 existing pass against a populated database.

## Not delivered

Declarative rule language and `apex rule lint|test`, risk-score customization, language/framework rule selectors, dashboard source and artifact upload, and every other area in the specification not listed above. See FEATURE_AUDIT.md.

---

# Release notes: APEX 0.11.0

Released 2026-12-20. This release upgrades the existing APEX reporting engine,
module transparency, export formats and shared request accounting. It does not
add a separate reporting application, findings database or scanner. The eight
original templates and five original formats remain available, and the
`apex-report/1` schema remains backward compatible. Implementation detail and
explicit gaps are in [REPORTING_ENGINE.md](REPORTING_ENGINE.md) and
[MODULE_CONTROL.md](MODULE_CONTROL.md).

## Highlights

- Thirteen additional report templates, for 21 total: web application, API
  security, network, DNS/email, cloud, container, supply chain, mobile,
  identity, AI/LLM, edge research, remediation plan and retest comparison. Each
  declares a domain scope and default section set; domain templates do not
  invent findings outside their recorded scope.
- Two additional export formats, CSV and DOCX, for seven total. CSV protects
  against spreadsheet formula execution without changing stored values. DOCX
  uses real headings, tables, severity labels and a monospaced source-location
  paragraph; it is optional and reports a missing `python-docx` dependency
  honestly.
- Section controls across 21 report sections. Section and filter selection is
  presentation-only: it never modifies findings, states or the stored scan.
  Reports record included and total finding counts and every section's inclusion
  state.
- Server-persisted report profiles in migration `0007_report_profiles.sql`.
  Profiles store template, format, sections, filters, branding and sealed-evidence
  visibility. A saved profile supplies its template only when the request does
  not name one; an explicit template still wins.
- Optional branding for organization, project, classification, footer and a
  validated hex colour. Branding adds presentation metadata only.
- Deterministic evidence-linked narrative with observations, inferences and
  limitations. Every statement carries an evidence basis and source references;
  inferences require human review. Generated prose cannot create technical
  evidence or upgrade verification state.
- Expanded report quality checks for application version, template identity,
  section catalogue integrity, domain-scope statements, narrative evidence basis,
  inference review flags and evidence visibility policy.
- Source-code context in PDF and DOCX is emitted only when a persisted source
  record exists. Missing subfields read `Not recorded`; absent source records no
  longer produce `file None` or `line None`.
- Shared, auditable `ResourceBudget` for outbound requests. HTTP client traffic
  and optional browser traffic acquire from the same per-target counter, with
  source labels, a bounded event log and an audit event when the limit is
  exhausted. Scope is still checked before budget acquisition, and the budget
  never grants authorization.
- The separate browser request counter was removed. Allowed browser navigations
  and HTTP(S) subresources are scope-validated first, then charged to the shared
  budget; blocked requests are recorded with their reason.
- Module control centre in the existing dashboard, backed by `GET /api/modules`.
  It shows the registered execution kind, capability, limitations, dependencies,
  profiles and registry-test counts. It configures nothing and starts no scan.
- Report centre improvements: section checklist, server-persisted profiles,
  branding controls, seven formats, domain-aware templates and explicit
  no-finding statements.

## Verification

- Full backend suite: 360 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite).
- Frontend browser suite: 7 passed, including the module control centre, report
  section/profile behaviour and mobile no-overflow checks for `/modules`.
- Focused reporting tests cover 21 distinct templates, domain-template absence
  wording, presentation-only sections, evidence-linked narrative, CSV formula
  escaping, DOCX headings/tables/source formatting and PDF source-context
  omission. API tests cover report-profile CRUD, saved-template application,
  branding and section selection plus module execution kinds. Core tests cover
  the shared ResourceBudget and HTTP client consumption.
- `python scripts/gen_examples.py` regenerated examples from real local
  laboratory scans: vulnerable web (19 findings), clean web (0), vulnerable
  WordPress (19) and clean WordPress (2). It produced 21 HTML and 21 PDF template
  previews; all 21 manifest entries passed quality evaluation. No example reports
  tool version 0.4.0.
- Reporting benchmark on persisted WordPress scan `7d1832d4f05c` (18 findings,
  three runs, medians): JSON 0.0063 s, Markdown 0.0034 s, HTML 0.0050 s, SARIF
  0.0002 s, PDF 0.1450 s, CSV 0.0030 s, DOCX 0.3718 s. This measures the
  reporting engine on one synthetic laboratory scan; it is not scanner capacity
  or a real-world performance claim.
- HTML, PDF and DOCX outputs were visually inspected for clipping, contrast,
  missing-value wording and source-code formatting. The module control and report
  centre were inspected at desktop and mobile widths.

## Upgrade path

- Run the normal migration step (`apex db migrate`, or start the API, which
  applies pending migrations). Migration 0007 adds the `report_profiles` table;
  it does not rewrite scans, findings, evidence or verification records.
- Existing scans retain their recorded `tool_version`. They are not relabelled
  as 0.11.0 scans.
- Existing report template identifiers, report API parameters and the
  `apex-report/1` schema continue to work. New fields are additive.
- Install `.[pdf]` for PDF and `.[docx]` for DOCX. Without those optional
  dependencies, the API returns an explicit unavailable response rather than
  fabricated output.
- Existing HTTP and browser scope rules, emergency stop, verification gate and
  evidence-redaction policy remain authoritative.

## Honest limits

- The 21 templates share one report model. Domain templates narrow presentation;
  they do not add scanner coverage or prove that an unrecorded domain was tested.
- CSV formula protection guards common spreadsheet execution prefixes but is not
  a substitute for reviewing exported files.
- DOCX and PDF are generated from report data, not pixel-identical renderings of
  the HTML. Very long evidence excerpts can span pages.
- The narrative is deterministic and evidence-linked. It is not an LLM and does
  not infer missing technical facts.
- The browser runtime remains optional. It was not available in this build
  environment, so no new browser observations are claimed. Its shared-budget code
  path is covered by budget unit tests but not by a live Playwright run here.
- Module counts describe the local backend registry at the time of inspection;
  catalogue tests are not functional scanners.
- Laboratory scans and reporting benchmarks are synthetic regression evidence.
  They are not independent precision, recall or capacity benchmarks.
- No independent security audit or comparative product benchmark was performed.

---

# Release notes: APEX 0.10.0

Released 2026-12-19. This release upgrades the existing APEX crawler, planner,
browser adapter and application map for deeper bounded discovery. It does not add
a separate scanner, dashboard or database. Implementation detail, measurements
and explicit gaps are in [DEEP_SCANNING.md](DEEP_SCANNING.md).

## Highlights

- Validated scan profiles (`quick`, `standard`, `deep`, `comprehensive`) with
  explicit page, depth, endpoint, request, concurrency and time budgets. Invalid
  values are rejected, not silently clamped.
- Recursive sitemap indexes, robots-declared sitemaps and HTML sitemap
  references, with sitemap documents and failures recorded. Sitemap page
  references beyond `max_pages * 4` are counted as omitted instead of being
  silently discarded, and the application map records the omission as an open
  assumption.
- Richer HTML discovery: `<base href>`, pagination links, meta refresh,
  `srcset`, lazy sources, media, frames and embedded objects, canonical and
  alternate links.
- URL canonicalisation for deduplication that preserves meaningful duplicate
  parameters and does not resolve dot segments, because path normalisation can
  change server-side authorization semantics.
- Bounded duplicate-content identity with `content_fingerprint` and
  `duplicate_of`, plus recorded redirect chains and discovery/navigation
  provenance.
- Optional native Playwright browser adapter. It reports unavailable unless a
  real engine imports and launches, scope-checks routes, aborts out-of-scope
  requests and enforces a separate browser request budget.
- Inventory-aware test dispatch after a crawl. Tests whose required asset type
  was not observed are skipped with a recorded reason; discovery rules and
  operator-supplied targets are exempt. The scan is not described as fully
  adaptive.
- Application map integration for deep crawl state, sitemap counts and omitted
  references, duplicate pages, browser states and blocked browser requests.
- Existing scope enforcement, request budgets, emergency stop, evidence store,
  verification policy, report schemas and SARIF output are preserved.

## Verification

- Full test suite: 350 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite).
- New deep-discovery tests: 20 passed, covering canonicalisation, HTML parsing,
  sitemap index detection, profile validation, planner enforcement, browser
  availability honesty, deep crawl behaviour and sitemap-omission reporting.
- Deep laboratory: 270 pages observed, one robots-blocked path, zero failures,
  six sitemap documents and no out-of-scope external request.
- Benchmark medians on the synthetic deep laboratory: `quick` 20 pages and 27
  requests in 0.565 s; `standard` 150 pages and 157 requests in 3.349 s; `deep`
  270 pages and 277 requests in 5.956 s; `comprehensive` 270 pages and 277
  requests in 5.966 s. Limits and coverage are reported with the timings.

## Honest limits

- Browser execution was not validated in this environment because Playwright is
  not installed. No browser observations are claimed. Browser subresources are
  scope-checked by the route interceptor but do not pass through `ScopedClient`.
- The deep laboratory is synthetic and was authored alongside the
  implementation. The results are regression measurements, not real-world
  precision, recall or capacity claims.
- `comprehensive` observed no more pages than `deep` because the fixture has no
  additional reachable content.
- No machine-learned crawl prioritisation, business-state exploration or
  source-to-runtime correlation is implemented.
- A missing finding still does not mean the application is secure. Coverage and
  the assumption ledger must be read with every result.

---

# Release notes: APEX 0.9.0

Released 2026-12-19. This release adds native source code intelligence and a
validated Module 25 edge-case research subset inside the existing APEX platform.
It does not add a separate product, scanner, dashboard, database or reporting
application. Details and explicit gaps are in
[SOURCE_CODE_INTELLIGENCE.md](SOURCE_CODE_INTELLIGENCE.md) and
[EDGE_CASE_RESEARCH.md](EDGE_CASE_RESEARCH.md).

## Highlights

- Native source intake, inventory, Python AST analysis, call graph, data-flow
  paths, incremental snapshots, bug genealogy and persisted source projects.
- Source findings flow through the shared findings database, evidence sealing,
  verification policy, review, API, dashboard, CLI and every report format.
- Exact dashboard section `SOURCE CODE INTELLIGENCE`, including a read-only source
  navigator served from recorded snapshot paths.
- `apex source projects|history|show|diff|reanalyze` and read-only source API
  endpoints. Re-analysis accepts only an already-registered root.
- Five Module 25 active probes in a loopback synthetic laboratory: single-use
  state replay, concurrent check/use, cache-key consistency, parser precedence and
  fail-open authorization. The cache result is an anomaly, not a vulnerability.
- Existing JSON, Markdown, HTML, SARIF and PDF report behaviour is preserved and
  extended additively.

## Verification

- Full test suite: 330 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite).
- New source integration tests: 6 passed. New Module 25 tests: 4 passed.
- Vulnerable source fixture: 5 source findings across 3 files. Clean fixture: 0.
- Incremental second scan reused unchanged AST facts and preserved findings.
- Dashboard source section, graphs, source navigator, Markdown/HTML/PDF reports
  were rendered and visually inspected.

## Honest limits

- Python is validated with the standard AST. PHP/JavaScript/TypeScript remain
  approximate. Other languages are inventory only.
- Dependency inventory is not vulnerability correlation; the existing SCA/OSV
  path remains separate.
- No file watcher, IDE integration or runtime correlation is implemented.
- Only five Module 25 areas have probes. Areas 25.3, 25.5, 25.7-25.10 and
  25.12-25.20 are not implemented.
- The edge laboratory demonstrates probe behaviour on synthetic state, not
  real-world precision or recall.
- Static source analysis never confirms a vulnerability.

---

# Release notes: APEX 0.8.0

Released 2026-12-19. This release extends the existing APEX platform with application inventory, recorded application structure, research hypotheses, coverage reporting and integrated visualisation. It does not add a separate product, scanner or reporting application. Implementation detail, provenance rules and explicit gaps are recorded in [APPLICATION_INTELLIGENCE.md](APPLICATION_INTELLIGENCE.md).

## Highlights

- Crawler enrichment: observed page titles, links, resources, third-party resources, form and input metadata, response headers, cookie attributes without values, discovery source and parent, observation timestamps, sitemap-only URLs, robots-blocked URLs, fetch failures and discovered-but-unvisited pages.
- An integrated application map built only from persisted observations: pages, resources, forms, endpoints, technologies, API documents, security controls, research hypotheses, architecture graph, Red Team Intelligence Graph, trust boundaries, authorization matrix, Security Assumption Ledger, coverage and limitations.
- Distinct provenance labels (`observed`, `declared`, `documented`, `inferred`, `unknown`) and distinct page states. Inferred relationships are marked and were not executed.
- Research hypotheses for observations such as an unobserved CSRF token or an API operation with no declared security requirement. Hypotheses are explicitly not findings and never enter confirmed-vulnerability counts.
- An inventory-derived scan plan with per-rule decisions, cost and rationale. It is advisory: only an explicit `exclude_tests` option is enforced. APEX does not claim fully adaptive scanning.
- New read-only application API and JSON, Mermaid and SVG exports. Exports are generated from stored nodes and edges, not hand-authored diagrams. PNG is not implemented.
- New dashboard views for overview, sitemap, architecture, Red Team graph, controls, hypotheses, authorization, assumptions and plan, with search, zoom, pan and node inspection.
- Additive application sections in the existing JSON, Markdown, HTML and PDF report outputs. Existing report schema and SARIF output are preserved.
- Laboratory `map` and `map-clean` fixtures, including a robots-blocked path, a sitemap-only orphan, a third-party script, forms, an OpenAPI document and a JavaScript API reference.

## Verification

- Full test suite on the development environment (Python 3.14.8, SQLite): 320 passed, 7 skipped, 12 warnings.
- New application-intelligence acceptance tests: 6 passed.
- `map` fixture: 13 pages discovered, 12 observed, 1 robots-blocked; 15 endpoints; 9 controls; 3 research hypotheses; 6 assumption-ledger entries.
- `map-clean` fixture: 0 research hypotheses and an observed CSRF token.
- Dashboard graph, node inspection, plan display, exported architecture SVG, HTML report and PDF layout were rendered and visually inspected.

## Honest limits

- No browser runtime is bundled or invoked. Module 6 browser assessment is not implemented; DOM, JavaScript and client-side behaviour were not observed.
- Business-logic and application-state exploration is not implemented.
- Source-code to runtime correlation is not implemented; no verified data-flow path is claimed.
- The scan planner is advisory. Automatic rule suppression is not implemented, so the scan should not be described as fully adaptive.
- Authorization assessment is populated only from operator-supplied identity comparisons in the existing API checks; otherwise the matrix is explicitly unassessed.
- The existing WordPress engine is retained but no new runtime WordPress intelligence was added.
- Scan planning does not run every rule against every URL, and coverage reports show what actually executed. A missing finding never implies security.
- Diagrams are relationship visualisations from recorded data, not proof of exploitability. Research hypotheses are not confirmed vulnerabilities.
- Laboratory results are regression checks, not real-world precision or recall.

---

# Release notes: APEX 0.6.1

Released 2026-12-19. This release hardens existing detection rules and adds a central verification-quality gate. It does not add a separate scanner or reporting application. Detailed changes, measurements and gaps are recorded in [DETECTION_QUALITY.md](DETECTION_QUALITY.md).

## Highlights

- A central detection-quality gate in `verify()` that records evidence independence, kinds and sources, baseline/control context and declared limitations for every finding. It can only downgrade a finding, never promote one.
- Non-confirming evidence shapes now block confirmation: reflection-only, version-only, error-signature, internal-entity-only, stored-HTML-only, parameter-name-only, serialized-signature, static-pattern and header-reflection.
- Reflected XSS, stored XSS, SQL injection error differentials, error-based NoSQL/LDAP/XPath probes, Host-header reflection, internal-entity XXE and WordPress version-range correlations no longer claim confirmation from their signal alone.
- CORS confirmation requires two distinct origins reflected with credentials, plus a no-Origin control.
- Bounded multi-sample response baselines with volatile-token normalisation, stability tracking, benign controls and CDN/WAF/soft-404 context.
- Append-only analyst review dispositions scoped to one finding instance. Reviews do not alter verification state, evidence or severity, and cannot suppress a rule globally.
- Instance-level evaluation helpers for hand-labelled components, separate from the existing rule-presence lab harness.
- Progressive `quick`, `standard` and `deep` profiles that select existing modules and enforce crawl page caps.
- Reports expose `verification.detection_quality` and `verification.review_disposition` from persisted records without synthesising missing values.

## Verification

- Full test suite on the development environment (Python 3.14.8, SQLite): 314 passed, 7 skipped.
- `apex quality` lab harness: TP=116, FP=0, FN=0 at rule-presence granularity, with the caveat above.

## Honest limits

- The registry policy inventory covered all 143 rules, but manual semantic review covered the high-risk detector families listed in DETECTION_QUALITY.md, not all 143 detectors.
- No browser execution is implemented. XSS and stored-XSS findings remain potential.
- `deep` is a bounded profile over existing modules, not new deep-analysis engines.
- No holdout benchmark, empirical confidence calibration or instance-level accuracy claim is made. The lab harness remains a regression check (TP=116, FP=0, FN=0 on its own fixtures), not real-world precision or recall.
- Zero false positives is not claimed and cannot be guaranteed.

---

# Release notes: APEX 0.6.0

Released 2026-12-19. This release upgrades the existing APEX reporting engine in place. It does not add a separate reporting application and preserves the existing JSON, Markdown, HTML and SARIF outputs.

## Highlights

- A structured finding model covering identification, affected component, detection, verification, reproduction status, root cause, impact/risk, remediation, CVE references and per-field provenance.
- Discovery methodology assembled from persisted asset, rule-execution, evidence, finding and verification records. Missing provenance is stated explicitly.
- Evidence integrity presentation with sealed/redacted detail, SHA-256 hashes and redaction metadata. Raw sensitive evidence is not exposed by report exports.
- Explicit reproduction status plus recorded environment, preconditions, authorization context, safe procedure, expected and observed behavior, limitations and missing evidence. The reporting layer never promotes a finding.
- Root-cause, impact, exploitation-status and remediation sections that show "Not recorded" rather than inventing values.
- Eight report templates: technical, executive, individual finding, bug bounty, WordPress, source audit, research and coverage.
- Scan timeline derived from real module, test, evidence, finding and verification timestamps, with API and dashboard filters.
- Historical scan comparison with new/changed/unchanged/not-observed findings. The resolved set is always empty unless positive remediation verification exists; no resolution is inferred from non-observation.
- Automated report QA for required fields, CVE/CWE formats, evidence, redaction, IDs, timestamps, schema and summary consistency.
- Interactive self-contained HTML report with search, state/severity filters and expandable technical sections.
- Optional PDF export generated from the same validated report model, not a dashboard screenshot. Requires the new `pdf` optional dependency (`reportlab`).
- Report API and CLI template, finding, comparison, asset/state/severity/confidence/date filters and sealed-evidence visibility controls.
- Dashboard report builder with locally saved report profiles, timeline and historical comparison views.

## Compatibility

- The report JSON schema remains `apex-report/1`; new sections are additive.
- Existing report formats and SARIF 2.1.0 structure are preserved.
- No migration was required.
- PDF is optional. If ReportLab is absent, PDF requests return an explicit unavailable response.

## Honest limits

- Timeline events are derived from persisted execution records, not a separate immutable event stream.
- CVE/CVSS enrichment uses data already persisted with findings or advisory correlations; report generation performs no live provider lookup.
- Root-cause analysis is limited to recorded evidence and labels weakness-class inference as `INFERRED`.
- DOCX export is not implemented.

---

# Release notes: APEX 0.5.1
