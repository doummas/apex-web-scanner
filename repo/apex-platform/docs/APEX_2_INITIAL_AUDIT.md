# APEX 2.0 initial audit

Date: 2026-12-21. Repository: `doummas/apex-web-scanner`, project root `repo/apex-platform/`.
Base commit inspected: `dcbbbb4` (branch `freebuff/e59f88627b1cd621fb50fd40`) plus the uncommitted review changes that were present at session start.

This audit was produced by reading the current source files and running the current test suite. It does not repeat observations from older audits without checking them.

## 1. Current project state (observed)

- Python package `apex/` with 23 sub-packages and 200 Python files (about 36,600 lines including tests).
- Entry points: `apex/cli.py`, `apex/scanner.py` (profiles -> orchestrator -> persistence), `apex/api/app.py` (FastAPI), static frontend under `apex/api/static/`.
- Core: `apex/core/{scope,budget,network_policy,client,registry,context,orchestrator,baseline,findings,graph,risk}.py`.
- Web: `apex/web/{crawler,checks,active,api,api_authz,browser,insertions,sqli,xss,identity,js,urlutil}.py`.
- Other domains: `apex/recon`, `apex/discovery`, `apex/intel`, `apex/wordpress`, `apex/source_intel`, `apex/scanascode`, `apex/vpi`, `apex/reporting`, `apex/security`, `apex/plugins`, `apex/research`, `apex/lab`, `apex/edgecases`.
- New in this session: `apex/oast/` (local callback OAST infrastructure).
- Database: SQLAlchemy Core with SQL migrations `apex/migrations/0001..0010`; only SQLite was exercised in this environment. PostgreSQL was not tested.
- Optional dependencies now installed for the test run: `reportlab`, `python-docx`, `grpcio`, `pypdf`. Without them 2 tests fail and 30 tests error (optional dependency imports, not code regressions).

## 2. Confirmed problems (source checked)

### 2.1 Foundation / network safety

| ID | File / function | Confirmed behaviour | Required change |
|---|---|---|---|
| A-01 | `apex/core/client.py::_check_destination_ips` (before this session) | Only checked resolved IPs when `scope.allow_cidrs` was set. Excluded CIDRs were ignored for hostnames, and a DNS resolution failure returned without error (fail-open). Resolution was not tied to the connection (TOCTOU gap). | Central `NetworkPolicy` that resolves once, validates every IPv4/IPv6 answer against allowed and excluded CIDRs, refuses mixed answers, fails closed, and pins the validated IP with original Host header and TLS SNI. Done. |
| A-02 | `apex/core/client.py::_request_once` (before this session) | Redirect following changed POST to GET only for 303. A 301/302 redirect after POST replayed the POST (and its body) to the new location. | Convert POST to GET for 301/302/303 and drop the body; keep method for 307/308. Done, regression tested. |
| A-03 | `apex/core/client.py` (before this session) | No structured handling of 429/503, `Retry-After` or overload circuit-breaking. | Mark throttled responses, bounded safe-method retries honouring `Retry-After`, per-host circuit breaker, budget per attempt. Done. |
| A-04 | `apex/core/client.py` | Automatic retries exist for GET/HEAD/OPTIONS only and consume budget. Confirmed by code and `tests/test_client_retries.py`, `tests/test_throttle_handling.py`. | Keep. |
| A-05 | `apex/web/browser.py` | Playwright is not installed and Chromium launch is not validated. Route interception enforces scope/budget in the handler, but it is not a network boundary (no policy-enforcing proxy). | Document honestly; browser exploration remains unverified. |

### 2.2 Status and coverage

| ID | File / function | Confirmed behaviour | Required change |
|---|---|---|---|
| B-01 | `apex/core/registry.py::coverage` | Earlier version crashed on uppercase/unknown statuses. Fixed in the previous review; this session added `inconclusive` as a separate count and kept unknown statuses as `not_run`. | Done, tested. |
| B-02 | `apex/core/registry.py::outcome_for_status`, `TestRun`, `ScanContext.mark` | Outcome vocabulary existed but was not attached to test runs or persisted outputs. | `TestRun.outcome` computed on mark and on load; persisted scan output includes `outcome`. Done. |

### 2.3 Detection gaps (confirmed by reading code)

| ID | Area | Confirmed state | Action this session |
|---|---|---|---|
| C-01 | SQL injection | Only error-signature differential in `checks.check_sqli_indicator`; no boolean or timing differential. | New `apex/web/sqli.py` engine with error, boolean, paired timing. `checks.check_sqli_indicator` delegates to it. Done, tested. OAST-based blind SQLi confirmation is NOT implemented. |
| C-02 | XSS | Reflection check only tested raw `<canary>` anywhere in HTML; no context classification. | New `apex/web/xss.py` context classifier integrated into `check_reflection`. Done, tested. Browser execution confirmation is NOT implemented (no Playwright). |
| C-03 | SSRF | Passive parameter-name heuristic only; no callback proof. | Added OAST provider and `WEB-SSRF-002` confirmed only by exact-token callback. Done, tested with vulnerable and clean lab fixtures. |
| C-04 | XXE | Internal entity expansion only, no external callback. | Unchanged. External/OAST XXE NOT implemented. |
| C-05 | Open redirect | Exact `Location == canary` echo only; no chain following, no protocol-relative/backslash/userinfo variants. | `check_open_redirect` now tests four variants, follows in-scope chains with browser URL normalization (backslash -> slash) and checks the final destination. Done, tested. |
| C-06 | CORS | Two arbitrary origins reflected with credentials only. No null-origin or parser-confusion tests, no preflight evidence. | Upgraded `check_cors`: arbitrary origins, `Origin: null` with GET+preflight confirmation, operator-supplied trusted-origin confusion variants. Done, tested. Findings state that data exposure is not established from headers alone. |
| C-07 | Exposure | HEAD-only; soft-404 equivalence used Content-Length + content-type equality; missing Content-Length could misclassify. | Upgraded `check_exposure`: two random-path GET bodies establish a soft-404 baseline; candidate GET body similarity decides equivalence; HEAD+GET independent evidence confirms. Done, tested without Content-Length. |
| C-08 | Request smuggling | Lab-only single CL+TE acceptance probe; no desync. | Unchanged; remains lab-only and never claims desynchronization. |
| C-09 | Path traversal | Normalization differential on file-like GET parameters only. | Unchanged. |

### 2.4 Authentication, identity, OAST

| ID | Area | Confirmed state | Action this session |
|---|---|---|---|
| D-01 | Identity isolation | One shared `ScopedClient` and cookie jar per scan; `api_authz` used static operator headers. | New `apex/web/identity.py` with one isolated client/jar/session per identity, CSRF-aware login workflow, positive-evidence verification, expiry detection and safe-method-only reauthentication. Integrated into `api_authz` for identities with a login workflow. Done, tested with two identities. |
| D-02 | OAST | No `apex/oast/` package existed. | New local loopback OAST provider (HTTP + UDP DNS via dnspython), unique DNS-safe tokens, exact-token correlation, dedupe, TTL, retention, explicit local-only availability. Done, tested. Public DNS OAST is NOT provided or claimed. |
| D-03 | Secrets | Evidence redaction exists (`apex/core/findings.py::redact`). Identity history stores metadata only; passwords cleared on close; stored scan config excludes `identities`. | Verified by tests. |

## 3. Confirmed working functionality (re-run in this environment)

- Scope enforcement, modes, budget accounting, rate limiting, emergency stop, audit logging: covered by the existing suite and new tests.
- Streaming bounded HTTP reads, retry policy, root discovery recovery, timeout classification, budget validation: existing tests pass.
- Registry/catalogue load, coverage, quality gates: existing tests pass.
- 70 VPI rules, reporting, scan-as-code, source intelligence, WordPress, API/protocol checks: existing tests pass (see `docs/APEX_REGRESSION_RESULTS.md`).
- Lab vulnerable/clean fixtures, including new `/product` (boolean), `/delay` (timing), `/login`, `/account`, `/whoami`, callback-enabled `/fetch`.

## 4. Unconfirmed hypotheses / not verified

- Real browser behaviour (Playwright/Chromium not installed). Browser egress enforcement is not proven against workers, service workers, WebSockets, popups, iframes or downloads.
- PostgreSQL compatibility (SQLite only).
- Real-target benchmark precision/recall (no Juice Shop, crAPI, WebGoat, DVWA, OWASP Benchmark or WAVSEP installed).
- HTTP/2 negotiation (httpx default is HTTP/1.1; h2 not installed or configured).
- Plugin example and containment (existing plugin library is Python-level only; no isolation).
- Worker crash recovery and multi-process scan operations (not exercised).
- Timing-based SQLi against high-latency real targets (only local lab and a synthetic jitter server were tested).

## 5. Architecture dependencies

- `scanner.run_scan` builds `Scope` -> `ResourceBudget` -> `ScopedClient` -> `ScanContext` -> `Orchestrator` -> persistence (`store.checkpoint`).
- Modules are selected by profile. New insertion-point normalisation runs at the end of `crawl`; appmap records its summary.
- `api_authz` creates identity sessions inside the scan and shares the scan budget; sessions are closed at the end of the module.
- `oast` provider is created in `run_scan` when `options.oast` is supplied, attached to `ScanContext.oast`, and stopped in the final `finally`.
- Optional dependency failures (Playwright, grpcio, reportlab, etc.) are handled by reporting unavailability rather than fabricating results.

## 6. Required changes / next steps

Implemented this session: Phases 1 (partly), 3 integration, 4, 5, and parts of 6. See `docs/APEX_2_ARCHITECTURE.md` for the exact status table.

Still required: browser installation and validated exploration, browser egress proxy, public/self-hosted remote OAST with DNS delegation, XXE OAST, blind SQLi OAST, scheduler with per-category explanations, business-logic state machine, plugin example and containment, HTTP/2, worker isolation/recovery, PostgreSQL tests, real benchmark runs, full line-by-line audit of all files.
Attack-path engine: partial, see docs/APEX_ATTACK_PATHS.md.

## 7. Test gaps

- New tests: `tests/test_network_policy.py`, `tests/test_throttle_handling.py`, `tests/test_outcomes.py`, `tests/test_oast.py`, `tests/test_oast_integration.py`, `tests/test_identity_isolation.py`, `tests/test_sqli.py`, `tests/test_detection_upgrades.py`, `tests/test_http_semantics.py`, plus previous `tests/test_insertion_points.py`.
- Not tested: Playwright paths, PostgreSQL, real third-party targets, HTTP/2, plugin isolation, worker crash recovery.

## 8. Migration risks

- No schema migration was needed this session. Test runs are stored without an `outcome` column; outcome is computed deterministically at load time from status and findings. If outcome rules change later, historical scans will show the new mapping.
- New catalogue entry `WEB-SSRF-002` changes the registered test count. Any consumer that hard-codes the registry size must be updated.
- `client.py` redirect behaviour change (POST -> GET on 301/302) matches browser semantics but changes requests for any module that previously relied on replaying POST to a redirect target.
