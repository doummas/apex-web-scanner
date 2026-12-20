# Feature audit against the Project APEX master specification (0.12.0)

Classification: EXISTING (works and is tested), NEEDS IMPROVEMENT, PARTIALLY IMPLEMENTED, MISSING, BLOCKED.
This audit was written before the 0.12.0 coding began and updated at the end of the work. Status reflects what is verified by tests in this repository, not what is planned. The 0.12.0 release implements Phase 1 (scan-as-code, policies, target control, dry-run planning, manifests, run control, dashboard builder). All other areas are listed so that their gaps are visible; they were not rebuilt.

## Phase 1: scan-as-code and execution control (delivered in 0.12.0)

| Capability | Status | Source | Tests | Known limitation |
|---|---|---|---|---|
| Versioned YAML/JSON scan configuration, JSON Schema | EXISTING (new) | `apex/scanascode/schema.py`, `docs/schemas/apex-scan-v1.json` | `tests/test_scan_as_code.py` | Schema is `apex.scan/v1` only; no migration tooling between schema versions yet |
| Safe loader (no tags, no aliases, duplicate keys, depth/size limits) | EXISTING (new) | `scanascode/loader.py` | `test_loader_*` | Size limit 512 KB |
| `apex config validate / explain / schema / presets / save` | EXISTING (new) | `apex/cli_config.py` | `test_cli_flow` | |
| Inheritance org/team/project/engagement, narrowing only | EXISTING (new) | `scanascode/resolve.py` | `test_child_cannot_widen` (5 cases), never-submit/exclude union test | URL include patterns and path prefixes must be provably narrower; unprovable cases are refused rather than guessed |
| Policies and presets | EXISTING (new) | `scanascode/presets.py` | `test_all_required_presets_exist`, `test_preset_modules_exist` | `cloud-review` and `source-only` are offline artifact review, not live cloud APIs |
| Module typed settings, `apex module list/settings` | EXISTING (new) | `scanascode/modules.py` | `test_api_module_settings_and_presets` | Settings map to existing scanner options only |
| Target control: URL include/exclude, path prefixes, methods, never-submit, user agent, sitemap seeds | EXISTING (new) | `core/scope.py` (central enforcement), `core/client.py` | `test_scope_url_controls`, launch test (excluded URL never requested) | Never-submit blocks non-safe methods; it does not inspect form semantics |
| Time windows and blackouts | EXISTING (new) | `scanascode/timewin.py` | `test_blackout_blocks_launch` | Enforced at launch; a scan that starts inside a window is not stopped when the window closes (use the duration budget) |
| Duration budget | EXISTING (new) | `scanner.py` watchdog | `test_duration_budget_stops_scan` | |
| Pause, resume, throttle | EXISTING (new) | `scanascode/store.py`, `scanner.py` poller, `client.paused` | `test_pause_halts_requests_and_resume_continues`, API test | Pause gates network requests; CPU-bound analysis already in flight finishes |
| Dry-run planner (`scan --plan`, `--explain`), no network | EXISTING (new) | `scanascode/plan.py` | `test_plan_sends_no_traffic`, API plan test (socket connect/getaddrinfo patched to fail) | Rule to module map is a static approximation; request numbers are ceilings, not predictions |
| Scan manifest with hashes, rule fingerprints, tool versions, drift check | EXISTING (new) | `scanascode/manifest.py`, migration `0008` | launch/manifest test, drift test | Dependency versions recorded for known packages only |
| Rule selection by id, domain, category, mode, intrusiveness, tags | EXISTING (new) | `scanascode/rules_select.py` | `test_rule_selection_reduces_rules` | No language or framework selector: registry has no such metadata (MISSING) |
| Declarative detection-rule language, `apex rule lint`, `apex rule test`, ReDoS guard | MISSING | none | none | Existing detection rules are Python classes; not built in 0.12.0 |
| Risk-scoring customization (organization severity/priority overrides) | MISSING | none | none | |
| Web scan builder, accurate dry-run preview, launch gating | EXISTING (new) | `api/static/scanascode.js` | `tests/frontend/builder.spec.mjs` (dark and light) | |
| Module Control Centre: status classes, runtime availability, typed settings forms | EXISTING (new) | `api/sac_routes.py`, `scanascode.js` | frontend spec, API tests | Settings form generates a configuration fragment; it does not store per-module state |
| Live pause/resume/throttle controls in the dashboard; cancel; emergency stop | EXISTING (new) for pause/resume/throttle, EXISTING for cancel/stop | `scanascode.js`, `api/sac_routes.py` | API control test | Dashboard live controls verified through the API test, not by a scripted live scan in the browser |
| Manifest view in the dashboard | EXISTING (new) | `scanascode.js` | API manifest test | Not covered by a browser test |
| Configuration secrets / identities in configs | BLOCKED by design | | | Identities stay in the CLI options file; no secret fields exist in the config schema |
| Source and artifact uploads from the dashboard | MISSING | | | `source_paths` and `artifacts` are CLI-only and refused by the API |

## Areas that already existed in 0.11.0 and were not rebuilt

| Area | Status | Notes |
|---|---|---|
| Scope, authorization, rate and budget enforcement, emergency stop | EXISTING | Extended with URL controls |
| Scanner orchestration, resume, cancel | EXISTING | |
| Recon: DNS, HTTP, TLS, ports, services | EXISTING | See `LIMITATIONS_AND_COVERAGE.md` |
| Crawling, forms, JS, API discovery, application map | EXISTING / NEEDS IMPROVEMENT | Playwright rendering is an optional external integration (browser module reports unavailable when absent) |
| Web checks and bounded active verification | EXISTING | Lab-validated only; see `DETECTION_QUALITY.md` |
| WordPress inventory and intelligence correlation | EXISTING | |
| Source analysis, research engine, edge-case lab | EXISTING | Edge lab is LAB_ONLY |
| Offline artifact review (cloud, IaC, container, IAM, mobile exports) | PARTIALLY IMPLEMENTED | Offline only |
| Reporting engine, 21 templates, 7 formats, report profiles | EXISTING | 0.11.0 |
| Review dispositions, audit log, retention | EXISTING | |

## Not started in this release

Each item below is MISSING unless noted. They are listed so none is mistaken for coverage.

- Recon expansion: certificate transparency, subdomain/passive intelligence sources, ASN/cloud asset discovery, technology graph.
- Crawling: authenticated session management beyond test identities, SPA state graphs beyond the optional browser module.
- Graphs: attack-path and asset-relationship graph analytics beyond the application map.
- Web/API: GraphQL schema depth analysis, OpenAPI-driven fuzz planning, rate-limit and business-logic suites.
- Live cloud read-only reviews (BLOCKED here: needs customer credentials and an authorization design).
- IaC and supply chain: SBOM generation, signature and provenance verification (PARTIALLY: dependency inventory exists).
- Mobile static review beyond exported manifests, identity-provider live assessment, AI/LLM application tests (offline rule stubs exist).
- Email security beyond SPF/DKIM/DMARC DNS observations.
- Research: hypothesis tracking dashboards, FP/FN measurement against external corpora (only lab ground truth exists).
- Reporting: new formats, compliance-framework mapping packs.
- Enterprise: SSO, RBAC, multi-tenant isolation, scheduled scans. Observability: metrics endpoint, structured tracing.
- Developer experience: LSP, IDE integrations, CI templates (ci-fast preset exists; no pipeline templates).
- Frontend: remaining pages were not redesigned; accessibility was exercised only by existing keyboard tests and the new specs.
