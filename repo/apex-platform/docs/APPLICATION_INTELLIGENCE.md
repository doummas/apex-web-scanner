# Application intelligence and security mapping (APEX 0.10.0)

APEX 0.10.0 extends the existing scanner, crawler, API assessment, WordPress engine, evidence store, verification gate and reporting engine. The 0.8.0 inventory model described here remains the basis; deep discovery and optional browser changes are documented in [DEEP_SCANNING.md](DEEP_SCANNING.md). It does not add a separate product, scanner or reporting application. The new inventory is produced by the `appmap` module from records already collected during the scan; it sends no requests of its own.

This document states what was implemented, how it is tested, and what remains unimplemented. It is an engineering record, not a claim that the whole 0.8 specification is complete.

## Data flow

1. The existing crawler records every page it observes, including title, links, resources, form fields, response headers, cookie attributes (never values), discovery source, parent URL and observation time.
2. Sitemap URLs and robots-blocked URLs are recorded as discovered, with their state. A discovered URL is not treated as an observed page.
3. The API module records parsed API documents and endpoint operations with their observation timestamps.
4. Optional identity comparisons record only status/allowed/denied observations; credentials and response bodies are not stored in the inventory.
5. The `appmap` module builds pages, resources, forms, endpoints, technologies, documents, controls, research hypotheses, architecture nodes/edges, Red Team Intelligence Graph nodes/edges/paths, trust boundaries, an authorization matrix and a Security Assumption Ledger from those records only.
6. The API, dashboard and report engine read the persisted application map. They do not invent missing nodes or edges.

## Provenance model

Every page, endpoint, node, edge, control, hypothesis and assumption carries a provenance label:

- `observed`: directly recorded from a response or request that the scanner made.
- `declared`: asserted by the application (for example a form action or a technology marker), but runtime behaviour was not established.
- `documented`: described by a specification such as an OpenAPI document.
- `inferred`: derived from a reference, script string or document relationship. Inferred items were not executed.
- `unknown`: the state could not be established, for example a robots-blocked page or an unvisited discovery.

Research hypotheses are marked `not_a_finding: true`. They are never counted as findings, never given a severity as a confirmed issue, and never enter `CONFIRMED` counts. A hypothesis records what was observed, the expected control, what remains unknown and a safe verification approach.

## Implemented capabilities

| Area | Implemented in 0.8.0 | Status |
|---|---|---|
| Crawl inventory | Page title, links, resources, third-party resources, forms and input metadata, headers, cookie attributes, discovery source/parent, timestamps, sitemap URLs, robots-blocked URLs, fetch failures, discovered-but-unvisited pages, recursive sitemaps, base href, pagination, duplicate identity and redirect chains | Implemented and tested |
| Website sitemap | Recorded page tree with observed, blocked and not-visited states; search and node inspection in the dashboard; sitemap section and diagram in reports | Implemented |
| Application architecture graph | Nodes and edges from recorded pages, resources, forms, endpoints, technologies, documents and observed relationships; labelled provenance | Implemented |
| Red Team Intelligence Graph | Entry points, assets, hypotheses, paths, trust boundaries and evidence; paths are marked unverified where no execution occurred | Implemented, research-only |
| Security-control coverage | Header, cookie, CSRF-token and mixed-content observations with explicit "presence is not enforcement" notes | Implemented |
| API inventory | OpenAPI/Swagger document records, documented operations, observed API calls from scripts, inferred API references | Implemented |
| Authorization matrix | Populated only from recorded identity-based comparisons; explicitly unassessed otherwise | Implemented when identities are supplied |
| Security Assumption Ledger | Absence of evidence, missing identities/source/browser, robots exclusions, control-presence limits and "missing finding is not security" | Implemented |
| Coverage reporting | Page/endpoint/control/hypothesis counts, not-visited and blocked states, plus the existing test-domain coverage | Implemented |
| Interactive dashboard | Search, type expand/collapse, node inspection, zoom, pan, JSON download, Mermaid/SVG links | Implemented |
| Report integration | Application sections added to JSON, Markdown, HTML and PDF; existing SARIF output preserved | Implemented |
| Export API | JSON, Mermaid and SVG for sitemap/architecture/RTIG; no fabricated data | Implemented |
| Safety | Scope checks before requests, robots handling, no exploitation, no credential attacks, no state-changing tests | Preserved |
| Deep discovery budgets | Validated quick/standard/deep/comprehensive profiles, explicit limit reasons, sitemap-omission reporting | Implemented and tested |
| Browser adapter | Optional Playwright execution with honest availability and scope-checked routes | Implemented; unvalidated here because Playwright is absent |

## Module-by-module position

1. **Intelligent scan planning**: `planning.py` produces a transparent per-rule decision, cost and reason list from recorded inventory. After a crawl establishes an inventory, dispatch is inventory-aware: a rule whose required asset type was not observed is skipped with the reason recorded in test runs. Discovery rules and operator-supplied targets are exempt. This is not a fully adaptive engine; there is no machine-learned prioritisation or autonomous test synthesis.
2. **Website structure discovery**: implemented through the crawler and sitemap records, with blocked and unvisited states kept distinct.
3. **Interactive sitemap**: implemented as a recorded page tree with search, state display and node inspection. It is not a screenshot or an invented tree.
4. **Application architecture graph**: implemented from recorded relationships. Inferred edges are dashed and labelled; they were not executed.
5. **Red Team Intelligence Graph**: implemented as a research graph with actual nodes, edges, paths and trust boundaries. Paths are not presented as proof of an exploitable attack path.
6. **Deep dynamic browser assessment**: an optional native Playwright adapter exists in `apex/web/browser.py`. It reports unavailable unless a real engine imports, launches and produces observations. In this development environment Playwright was absent, so no browser observations were claimed. Browser traffic is scope-checked by a route interceptor, but subresources do not pass through `ScopedClient`; see [DEEP_SCANNING.md](DEEP_SCANNING.md).
7. **Context-aware input intelligence**: partial. Observed form fields and endpoint parameters are inventoried, but browser-driven input context, client-side validation and stateful multi-step flows were not exercised.
8. **Advanced deep security scanning**: existing detection rules remain, now accompanied by inventory context and inventory-aware dispatch. APEX does not run every rule against every URL. The coverage report shows what actually executed, and skipped tests record their reason.
9. **Advanced authorization assessment**: implemented only when authorized identities are supplied to the existing API authorization checks. Comparisons produce recorded observations. Without identities the matrix is explicitly unassessed. No credential attacks or privilege escalation are performed.
10. **Business logic and application state analysis**: not implemented as automated state exploration. Forms and endpoints are inventoried, but APEX does not submit business-critical forms or change production records.
11. **Advanced API assessment**: the existing API module now records API documents, operations, parameters and observed/inferred endpoint sources. Full API schema fuzzing and authorization bypass automation are not implemented.
12. **Deep WordPress intelligence**: the existing WordPress engine is retained. The new inventory consumes recorded WordPress technology data but does not add runtime WordPress hook discovery or a new WordPress scanner.
13. **Source-code and runtime correlation**: not implemented. No verified source-to-runtime data-flow path is claimed. The ledger records when no source code was supplied.
14. **Adaptive scan planner**: partial and advisory, as described in item 1. Do not describe the scan as fully adaptive.
15. **Intelligence-based finding correlation**: findings are attached to inventory nodes only by exact recorded asset URL. Hypotheses remain separate from findings. Broader multi-signal correlation is not claimed.
16. **Coverage and assumption reporting**: implemented in the application map, dashboard and reports, including not-recorded and not-verified values.
17. **Interactive dashboard**: implemented in the existing vanilla-JavaScript dashboard. It is not a separate application.
18. **Reporting**: implemented additively in the existing report engine. JSON, Markdown, HTML, SARIF and PDF outputs remain available. PDF is generated from report data, not a dashboard screenshot.
19. **Safety, scope and reliability**: existing scope enforcement remains mandatory for every request. Discovered assets still pass scope checks before active assessment. No exploitation, persistence, destructive testing or denial-of-service capability was added.
20. **Acceptance testing**: `tests/test_appmap.py` covers provenance, sitemap states, graph integrity, hypothesis/finding separation, clean-target comparison, plan enforcement, report integration and export API behaviour. The full suite result for this build is recorded below.

## API

- `GET /api/scans/{id}/application` returns the persisted application map. A scan without the module returns 404; it does not return an empty fabricated map.
- `GET /api/scans/{id}/application/export?fmt=json` returns the stored JSON.
- `GET /api/scans/{id}/application/export?fmt=mermaid&view=sitemap|architecture|rtig` returns a Mermaid diagram generated from recorded relationships.
- `GET /api/scans/{id}/application/export?fmt=svg&view=sitemap|architecture|rtig` returns an SVG diagram generated from the same records.

PNG export is not implemented. No rasteriser dependency was added, and the API returns 422 for unsupported formats rather than inventing an image.

## Reporting

The existing report JSON schema remains `apex-report/1`; `application_inventory` is additive. Markdown and HTML gain an Application intelligence section with sitemap, endpoint inventory, architecture diagram, RTIG, trust boundaries, controls, research hypotheses, authorization matrix, assumption ledger and plan rationale. PDF gains the corresponding tables and a note that diagrams are available through the export API. SARIF is unchanged.

When the inventory is absent, reports state that it was not recorded and that this is not evidence that the application has no pages or endpoints. When a field is unavailable, reports show "Not recorded" or "Not verified"; they do not fill gaps with assumptions.

## Laboratory validation

The `map` lab target contains nested pages, a sitemap-only orphan page, a robots-blocked path, a third-party script, a search form, a login form without a CSRF token, an OpenAPI document without declared security and a JavaScript API reference. The `map-clean` target adds a CSRF token and secures the OpenAPI document.

Observed results on the development environment:

- `map`: 13 pages discovered, 12 observed, 1 robots-blocked; 15 endpoints; 9 controls; 3 research hypotheses; 6 assumption-ledger entries.
- `map-clean`: 0 research hypotheses; CSRF token observed; no "missing security requirement" hypothesis.
- Full test suite: 320 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite).
- New application-intelligence tests: 6 passed.

These are laboratory regression results. They are not a real-world precision or recall measurement, and the fixtures were written alongside the implementation.

## Known gaps

- Browser assessment requires an installed Playwright runtime. It was unavailable in this build environment, so dynamic DOM and JavaScript behaviour remain unvalidated here. Browser subresources are scope-checked by the route interceptor but do not pass through `ScopedClient`.
- No automated business-logic or application-state exploration.
- No source-to-runtime data-flow correlation. Deep crawling does not change this.
- Scan planning is inventory-aware after a crawl but is not fully adaptive; no machine-learned prioritisation or autonomous test synthesis is implemented.
- Authorization assessment requires operator-supplied identities and covers only the existing API checks.
- No PNG export and no bundled rasteriser.
- Architecture and RTIG diagrams are relationship visualisations, not proof of exploitability.
- A missing finding still does not mean the target is secure. Coverage and the assumption ledger must be read with every result.
