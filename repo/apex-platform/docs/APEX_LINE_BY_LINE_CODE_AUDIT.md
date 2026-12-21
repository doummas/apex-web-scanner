# APEX line-by-line code audit

Status: **INCOMPLETE**. This session audited the changed modules and the modules listed below. The remaining first-party files (see `docs/APEX_CODE_AUDIT_INVENTORY.md`, status `NOT_STARTED`) have not been reviewed line by line for this mission. Section 22 asks for every file; that requirement is not yet met. The final release decision reflects this.

## 1. Scope of the audit performed

### New files written and read in full this session

| File | Lines (approx) | Review focus | Result |
|---|---:|---|---|
| `apex/core/network_policy.py` | 150 | DNS resolution, CIDR allow/exclude, mixed answers, CNAME, pinning, fail-closed behaviour | Reviewed while writing; edge cases covered by `tests/test_network_policy.py` |
| `apex/oast/models.py`, `event_store.py`, `correlation.py`, `callback_server.py`, `provider.py`, `__init__.py` | 560 total | Token uniqueness/entropy, attribution, expiry/retention, loopback binding, thread safety, correlation semantics | Reviewed; case-sensitivity defect found and fixed (BUG AX2-005) |
| `apex/web/identity.py` | 400 | Session isolation, CSRF handling, positive verification, expiry/reauth, secret handling, metadata history | Reviewed; expiry/reauth defect fixed (AX2-007) |
| `apex/web/sqli.py` | 380 | Candidate bounds, differential controls, timing statistics, inconclusive handling, payload safety | Reviewed; DB fingerprints and pairwise timing verified with lab and unstable-control tests |
| `apex/web/xss.py` | 170 | Context state machine, encoding detection, attribute/URL/script/comment/RCDATA handling | Reviewed; unit tests for each context |
| `tests/test_network_policy.py`, `test_throttle_handling.py`, `test_outcomes.py`, `test_oast.py`, `test_oast_integration.py`, `test_identity_isolation.py`, `test_sqli.py`, `test_detection_upgrades.py`, `test_http_semantics.py`, `test_insertion_points.py` | 1,500 total | Test validity (no weakened assertions) | Read in full while writing |

### Existing files reviewed (changed regions plus direct callers)

| File | Reviewed area | Result / issue |
|---|---|---|
| `apex/core/client.py` | `_guard`, destination pinning, `_send_and_read` use, redirect loop, retries, throttle handling, `on_throttle` observer, cookie handling | Fixed POST redirect method/body (AX2-002), added pinning + SNI verification; throttle observer called for every 429/503 and before `TargetThrottled`; observer failure cannot break a request |
| `apex/core/registry.py` | `TestOutcome`, `outcome_for_status`, `TestRun`, `coverage` | `inconclusive` counted separately; unknown status treated as `not_run` gap; case-insensitive status keys |
| `apex/core/context.py` | `mark`, `note_throttle`, `guarded`, client wiring, shared-state helpers | Per-task throttle counter; zero-finding executed/not-applicable run becomes `inconclusive` after its own throttled probe; guarded checks mark inconclusive when `TargetThrottled` propagates; findings keep their outcome; no running loop is a safe case |
| `apex/store.py` | Checkpoint light state, `load_scan` outcome | New keys persisted; outcome recomputed on load; no identity credentials in stored options |
| `apex/scanner.py` | `m_crawl` insertion points, `m_appmap`, OAST lifecycle | Insertion-point discovery/store added; OAST stop in `finally`; lab gating unchanged |
| `apex/web/insertions.py` | Whole file on creation earlier and reuse here | 10 locations; eligibility annotations; bounded nested paths |
| `apex/web/checks.py` | `check_cors`, `check_exposure`, `check_reflection`, `check_open_redirect`, `check_sqli_indicator` delegation, `_redirect_chain` | Defects AX2-008, AX2-009, AX2-010, AX2-011 fixed and tested |
| `apex/web/active.py` | `check_ssrf`, `_ssrf_oast`, `_safe_get`, `run` | SSRF OAST rules; every active check runs through `ctx.guarded`; swallowed throttle is noted and turns a zero-finding run inconclusive; lab `/fetch` fetch restricted to loopback |
| `apex/web/api_authz.py` | `_ensure_sessions`, `_as`, BOLA login failure handling, guarded checks, session close | Session isolation and inconclusive-on-login-failure added; session-request throttle noted; each API check runs through `ctx.guarded`; existing static-header path unchanged |
| `apex/web/browser.py` | `availability`, `run`, route handler, `_dom_links` | Read; Playwright unavailable; route interception is not a security boundary (documented, not fixed) |
| `apex/catalogue_ext.py` | `WEB-SSRF-002` row | Rule policy CORR, explicit limitations |
| `apex/lab/apps.py` | `/login`, `/account`, `/whoami`, session auth in `_who`, `/product`, `/delay`, `/fetch`, `/redir` | Lab fixture regex bug (AX2-006) and backslash open-redirect fixture fixed |
| `tests/conftest.py` (lab fixture helpers), `tests/test_web_wp.py`, `tests/test_api_services.py` | Usage constraints on findings/evidence | Existing expectations preserved; re-verified by targeted runs |
| `docs/COMPETITIVE_GAP_ANALYSIS.md` | Read (existing uncommitted document) | Used as context; capability claims cross-checked against source |

### Not started in this session

- `apex/api/*` (16 files), `apex/cli*.py`, `apex/store.py` schema layer beyond changed lines, `apex/config.py`, `apex/scanconfig.py`, `apex/scanascode/*` (14), `apex/reporting/*` (8), `apex/vpi/*` (12), `apex/wordpress/*` (5), `apex/recon/*` (6), `apex/source_intel/*` (6), `apex/security/*` (4), `apex/research/*` (20), `apex/intel/*` (4), `apex/discovery/*` (4), `apex/scanascode`, `apex/plugins/*`, `apex/sast/*`, migrations, frontend JS/HTML/CSS, WordPress PHP agent, scripts, and all existing tests not touched.
- Lab fixtures (162 files under `apex/lab`, examples) were not audited line by line; they are test data and were exercised by the suite.
- 471 of 517 tracked/untracked project files have status `NOT_STARTED` in the inventory (including binary fixtures, docs and unmodified tests).

## 2. Per-function checks performed on reviewed files

For the reviewed files the following were checked by reading and by tests:

1. Every public function has defined behaviour for error inputs: empty endpoints (no crash, `not_applicable`/`executed` with detail), zero budget (`BudgetExceeded` -> handled), out-of-scope URL (`OutOfScope` propagates), cancellation/emergency stop, transport failure (`TargetThrottled`, timeouts).
2. Network paths: only `ScopedClient` performs HTTP in reviewed modules; OAST server binds loopback; lab `/fetch` restricted to loopback; redirect chain bounded to 5 hops.
3. Data handling: no `eval`/`exec`/shell calls in reviewed modules; JSON/XML edits use structural functions; SQLi payload strings are fixed literals with per-probe random markers; response bodies are only parsed with bounded regex/JSON.
4. Findings/evidence: every finding has rule id registered in catalogue, asset/component set, evidence items with independent keys, state justified by policy; no finding is emitted from HTTP 200 alone or from absence of a signal.
5. Secret handling: no password/cookie/token in history, evidence detail, stored state or options; redaction applied before persistence.

## 3. Gaps in the audit

- Static analysis tools (ruff, mypy, bandit, semgrep) were not installed or run for this document; syntax was exercised by the test suite import of every module under test, not by a separate AST/lint pass over all files.
- No review of the API authentication/multi-tenant layer, report template escaping, frontend XSS, migration correctness, or plugin loader was performed this session.
- A complete section 22 audit requires reviewing every `NOT_STARTED` file with per-function findings. This remains an open blocker for the final release decision.
