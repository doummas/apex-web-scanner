# APEX 2.0 architecture

This document describes the implemented architecture and separates verified components from partial ones.

## 1. Module map

```
apex/
  cli.py, scanner.py          entry points; profiles -> orchestrator -> store
  core/
    scope.py                  target bounds (schemes, hosts, ports, paths, methods, CIDRs, modes)
    network_policy.py         NEW: destination resolution, CIDR/CNAME validation, IP pinning
    budget.py                 request budget, per-host counters, audit snapshot
    client.py                 ScopedClient: guards, throttling, retries, redirects, pinning, cookies
    registry.py               catalogue, TestRun, status -> outcome, coverage counts
    context.py                ScanContext: report/mark/notes, shared state, oast handle
    orchestrator.py           module execution, timeouts, watchdog, checkpoint callbacks
    baseline.py, findings.py  baseline response model, Finding/Evidence, redaction, quality gates
    graph.py, risk.py         finding relationships and risk aggregation
  oast/                       NEW: models, event_store, callback_server, correlation, provider
  paths/                      NEW: deterministic attack-path composition over recorded findings
  web/
    crawler.py, urlutil.py    crawling, URL normalisation, parameter discovery
    insertions.py             NEW: normalized insertion points and request templates
    sqli.py                   NEW: differential SQLi engine (error, boolean, timing)
    xss.py                    NEW: reflection context classifier
    identity.py               NEW: isolated identity sessions with login workflows
    checks.py                 passive/light active checks (headers, CORS, exposure, reflection, redirect, SQLi indicator)
    active.py                 active checks incl. SSRF OAST check (WEB-SSRF-002)
    api.py, api_authz.py      API discovery checks; BOLA/BFLA with identity sessions
    browser.py                Playwright exploration (unavailable here)
  recon/, discovery/, intel/, wordpress/, source_intel/, scanascode/, vpi/, reporting/,
  security/, plugins/, research/, lab/, edgecases/, api/   existing domain modules
```

## 2. Runtime flow

1. `scanner.run_scan(options)` validates the target and scope, loads the catalogue, creates `ResourceBudget` and `ScopedClient(scope, budget=...)`.
2. Optional OAST: when `options["oast"]` is set, `LocalOASTProvider` starts on loopback, attaches to `ScanContext.oast`, and records `availability()` in shared state.
3. `ScanContext` is passed to `Orchestrator`, which runs the profile's modules in order and persists checkpoints via `store.checkpoint`.
4. `crawl` populates endpoints/pages. At the end of `m_crawl`, `insertions.discover_points` normalises endpoints into shared `insertion_points` and `insertion_points_summary`.
5. `appmap` builds the application graph and stores `insertion_points_summary` in the inventory; `planning` derives a coverage plan and enforces it.
6. Each check calls `ctx.report(Finding(...))` and `ctx.mark(test_id, status, detail, count)`; marks fill `TestRun.outcome` via `registry.outcome_for_status`.
7. `store.save_scan` stores findings, test runs and a whitelist of light shared state (`insertion_points`, `insertion_points_summary`, `oast_availability`, ...). `store.load_scan` recomputes each test run's `outcome`.
8. The OAST provider stops in a `finally` block.

## 3. Status of APEX 2.0 requirements

| Area | Status | Notes |
|---|---|---|
| Scope/DNS/IP policy, pinning, redirects, budget, throttling | Implemented, tested | `network_policy.py`, `client.py`; see `APEX_NETWORK_SECURITY.md` |
| Test outcome vocabulary + coverage persistence | Implemented, tested | executed/not_run/blocked/skipped/inconclusive -> CONFIRMED/POTENTIAL/NEGATIVE/INCONCLUSIVE/BLOCKED/NOT_TESTED |
| Insertion-point engine | Implemented, tested | query, form, JSON, nested JSON, XML, XML attribute, multipart, cookie, header, path; ineligible points annotated |
| Identity isolation and authentication verification | Implemented, tested | login-based identities only; static headers still supported |
| OAST infrastructure | Partial | local loopback HTTP+DNS provider implemented and tested; no public DNS/remote provider |
| SQLi detection | Partial | error, boolean, paired timing in `sqli.py`; OAST blind SQLi NOT implemented |
| XSS detection | Partial | context classification implemented; no browser execution confirmation |
| SSRF detection | Partial | passive heuristic + OAST-confirmed rule `WEB-SSRF-002`; local callbacks only |
| XXE detection | Partial | internal entity expansion only; no external callback |
| Open redirect, CORS, exposure detection | Implemented, tested | upgraded in `checks.py`; redirect chain + final destination |
| Application intelligence / RTIG | Existing, tested | `appmap.py` graph, provenance; insertion-point summary added |
| Planning and cost model | Existing, partial | enforcement by live types; no per-category scheduling explanations |
| Attack-path engine | Partial | `apex/paths` composes declared finding-rule chains into ranked paths; no interactive validation, exploitation or UI rendering |
| Business-logic state machine | NOT implemented | no workflow inference or invariant replay |
| Browser exploration | NOT implemented / unavailable | Playwright not installed; route-handler checks exist but unverified; no egress proxy |
| HTTP/2, HTTP/3 | NOT implemented | HTTP/1.1 only |
| Plugin example and containment | NOT implemented this session | plugin library exists; no sandbox |
| Worker isolation/recovery | Partial (existing) | not stress-tested here |
| PostgreSQL | Unverified | SQLite only |
| Benchmarks on real targets | NOT done | lab quality tests only |
| Documentation set | This session | 14 mandatory docs + 6 audit docs |
| Full line-by-line audit of all files | INCOMPLETE | see `APEX_CODE_AUDIT_INVENTORY.md` |

## 4. Key invariants

- All HTTP goes through `ScopedClient` with scope re-check and budget acquisition per attempt; the client refuses requests when scope checks fail and never follows off-scope redirects.
- A finding state is not raised above what evidence supports: OAST-confirmed rules need two independent evidence items; absence of callback/timeout is INCONCLUSIVE, not NEGATIVE.
- Identity sessions never share cookie jars; secrets are not written to findings, history, scan state or stored config.
- No module claims browser, OAST-public, benchmark or PostgreSQL results that were not actually exercised.

## 5. Module orchestration additions

- `scanner.py::m_crawl` now stores `insertion_points` (list of dicts) and `insertion_points_summary` (location counts + total) in `ctx.shared`; `m_appmap` copies the summary to `application_map["insertion_points_summary"]`. Both are included in persisted light state.
- `scanner.py::run_scan` owns the OAST provider lifetime.
- `api_authz.run` owns identity manager lifetime and shares the scan budget.

## 6. Deployment notes

- Python virtual environment `.venv`; optional extras `[dev,pdf,docx,grpc]` plus `pypdf` are needed for the full test suite (PDF/DOCX/gRPC report and service tests).
- Playwright/Chromium are not installed; browser module reports unavailable and is skipped.
- Local OAST binds loopback only; scans in containers need loopback reachability from the target under test. Remote targets cannot call back to a loopback-only listener; `WEB-SSRF-002` availability states this explicitly.
