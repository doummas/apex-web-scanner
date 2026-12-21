# Competitive gap analysis

Purpose: close the major detection and engineering gaps against professional web security testing tools.
Every finding below was checked against the current source in `repo/apex-platform/`.

Statuses: CONFIRMED = the source shows the behaviour. PARTIAL = a subset exists. MISSING = no code.

## 1. Summary of what exists today

- Shared scoped HTTP client: `apex/core/client.py` (`ScopedClient`). Scope, resolved-IP scope, budget, rate limit, timeout, retries, response cap are enforced there.
- Central baseline/differential helpers: `apex/core/baseline.py`.
- Active web checks: `apex/web/active.py` (17 checks).
- API/protocol checks: `apex/web/api.py` (OpenAPI parse, JWT analysis), `apex/web/api_authz.py` (BOLA, BFLA, data exposure, mass assignment, OIDC, SAML, gRPC, WebSocket).
- Crawler with limits: `apex/web/crawler.py`.
- Browser adapter: `apex/web/browser.py` (honest "unavailable" when Playwright is missing).
- Findings have states, confidence, severity, evidence and verification policy: `apex/core/findings.py`.
- Registry with modes and implemented flags: `apex/core/registry.py`, `apex/catalogue.py`.
- Test accounting through `ScanContext.mark()` and `test_allowed()`.
- VPI: `apex/vpi/` with 70 rules, connectors, pipeline and UI.
- Identity/plugin library: `apex/security/`, `apex/plugins/` (DB-API only, not wired into FastAPI).

## 2. Findings

| ID | Area | Status | Source | Impact on detection | Impact on reliability/safety | Required fix | Acceptance criteria | Tests needed |
|---|---|---|---|---|---|---|---|---|
| G-01 | Active test targets | PARTIAL | `apex/web/active.py::_get_eps`, `_probe_targets` | Most active checks only use GET query parameters (`e["method"] == "GET"`). POST form, JSON, XML, multipart, header and cookie insertion points are not tested. | Real APIs and SPAs are under-tested. | Build a universal insertion-point engine and request templates. | Every major input type discovered and mutated in tests. | `tests/test_insertion_points.py` |
| G-02 | SSRF | CONFIRMED | `apex/web/active.py::check_ssrf`, `apex/catalogue_ext.py` entry | Parameter-name/value heuristic only. No server-side callback or interaction is proven. | Weak signal; misses SSRF without a URL parameter; risks noise. | OAST-backed validation using a controlled callback. | SSRF confirmed only with callback evidence; clean target yields no finding. | OAST tests + clean-target negative test |
| G-03 | SQL injection | PARTIAL | `apex/web/active.py` error-signature checks (NoSQL/LDAP/XPath). No SQLi differential module. | Error heuristics only; no boolean/time differential, no timing stability handling. | Single-looking error cannot be confirmed; unstable timing would be wrongly reported. | Extensible SQLi engine: error differential, boolean differential, timing differential with stability and baseline checks. | Known vulnerable cases detected; clean controls negative; unstable timing INCONCLUSIVE. | `tests/test_sqli.py` |
| G-04 | XSS | PARTIAL | `apex/web/checks.py::check_reflection`, `apex/web/active.py::check_domxss` | Reflection + HTML-context only. No attribute/JS/URL context analysis, no DOM source/sink flow, no browser execution. | Over-reports unencoded reflection as XSS; under-detects DOM XSS. | Context-aware analysis plus browser-based execution confirmation with harmless canary. | Execution evidence for confirmed XSS; no finding for encoded reflection. | `tests/test_xss.py` with and without browser |
| G-05 | Open redirect | MISSING | Not found in active checks | Not tested. | Missed finding class. | Redirect normalization and final-destination validation tests. | Cases for absolute, protocol-relative, backslash, encoded and prefix bypasses detected/verified. | `tests/test_redirect.py` |
| G-06 | CORS | MISSING | Not found in active checks | Not tested. | Missed finding class. | Reflected origin, null origin, suffix confusion, preflight, credential handling. | Behaviour table for each case with evidence. | `tests/test_cors.py` |
| G-07 | Exposure detection | PARTIAL | Hard-coded path lists in `apex/web/active.py::check_exposure` | Small fixed list; no soft-404 baseline, no chunked handling. | False positives/negatives on varied servers. | Configurable fingerprints + soft-404 baseline + response semantics. | Soft-404 target yields no exposure finding; known exposed path yields one. | `tests/test_exposure.py` |
| G-08 | XXE | PARTIAL | `apex/web/active.py::check_xxe` | Internal entity only; no OAST, no external interaction. | Cannot confirm blind XXE; risks file access if extended carelessly. | Safe external interaction via OAST; never reads local files. | Blind XXE confirmed via callback only. | `tests/test_oast.py` |
| G-09 | Request smuggling | CONFIRMED | `apex/web/active.py::check_smuggling` | Single CL/TE acceptance check; does not establish desynchronization. | Unreliable; must not run on production by default. | Lab-gated protocol testing with explicit opt-in; uncertain = INCONCLUSIVE. | Lab fixture shows the expected result; normal target stays INCONCLUSIVE/BLOCKED. | `tests/test_smuggling.py` (lab only) |
| G-10 | Status vocabulary | CONFIRMED | `apex/core/findings.py` State; detectors use STATE constants | Findings only carry CONFIRMED/POTENTIAL/INFORMATIONAL. There is no NEGATIVE/INCONCLUSIVE/BLOCKED/NOT_TESTED/ERROR outcome per test. | Inconclusive results can look like clean scans; blocked tests can look like negatives. | Add explicit outcome vocabulary and record it per test. | Every test result is one of the documented statuses; inconclusive is never reported negative. | `tests/test_outcomes.py` |
| G-11 | Coverage accounting | CONFIRMED | `apex/core/registry.py::coverage`, `apex/quality.py` | Coverage counts registry entries and run statuses; a name-based heuristic still counts as executed. | Numbers can overstate real coverage. | Separate discovered/eligible/scheduled/executed/confirmed/inconclusive/skipped/failed; heuristics must not count as executed. | Coverage sum equals total; heuristic excluded from executed counts. | Update `tests/test_detection_quality.py` and add `tests/test_coverage.py` |
| G-12 | ERROR and HTTP 429/503 handling | PARTIAL | `apex/core/client.py`; `apex/core/budget.py` | No structured classification of 429/503, WAF interference or target instability; no `Retry-After` use. | Throttling can look like a clean result. | Structured classification, bounded retries, `Retry-After` respect, inconclusive outcome. | 429/503 yields INCONCLUSIVE/BLOCKED, not negative. | `tests/test_error_handling.py` |
| G-13 | Authentication and identity isolation | CONFIRMED | `apex/core/client.py` (single client, single cookie jar) | One identity per scan; no login macros, CSRF refresh, reauthentication or identity isolation. | No authenticated multi-identity testing; cookie contamination risk. | Identity contexts with isolated clients/jars, login macros, session state tracking. | Two identities never share cookies; expired session tracked. | `tests/test_auth_identity.py` |
| G-14 | BOLA/BFLA | PARTIAL | `apex/web/api_authz.py::check_bola`, `check_bfla` | Needs operator-supplied IDs; ownership mapping and non-GET safety handling limited. | Incomplete coverage; risky state-changing tests could run. | Discovery of candidate IDs, ownership evidence, owner vs non-owner comparison, safe non-GET gating, rollback for lab. | Owner/non-owner matrix produced; state-changing tests gated. | `tests/test_authz_matrix.py` |
| G-15 | Browser exploration | CONFIRMED | `apex/web/browser.py` | Playwright not installed; no SPA route discovery, interaction traces or browser-to-API correlation in the current engine. | Cannot claim SPA coverage. | Playwright integration with scope enforcement, configurable budgets and traces. | Deterministic SPA fixture explored; unapproved host blocked. | `tests/test_browser.py` (if Playwright installed) |
| G-16 | Input discovery breadth | PARTIAL | `apex/web/crawler.py`, `apex/web/api.py` | URL/parameter discovery exists; JSON/XML/multipart/cookie/header/path/GraphQL variables not modeled. | Under-tested surfaces. | Normalized insertion-point model (see `docs/INSERTION_POINT_ENGINE.md`). | Each supported type produces an insertion point and evidence. | `tests/test_insertion_points.py` |
| G-17 | Evidence honesty | PARTIAL | `apex/core/client.py` (`Resp.text`, `truncated`), `apex/web/active.py` | Evidence records HTTP exchanges; reconstructed vs raw transport not distinguished. | Reproducibility claims may be too strong. | Explicit evidence source labels (reconstructed vs wire bytes) and redaction controls. | Evidence records source label; truncated bodies flagged. | `tests/test_evidence.py` |
| G-18 | Plugin framework | PARTIAL | `apex/plugins/runtime.py`, `apex/plugins/manifest.py` | Library exists but no working example plugin or end-to-end integration in scans. | Extensibility claim not demonstrated. | One working example plugin, integration tests, isolation boundaries. | Example plugin runs in a scan and its findings appear. | `tests/test_plugin_integration.py` |
| G-19 | OAST | MISSING | No `apex/oast/` | No callback service or correlation. | Blind detection impossible. | Self-hosted callback server, correlation, event store, retention (see `docs/OAST_ARCHITECTURE.md`). | Callback event correlated to a test and scan; expired events cleaned. | `tests/test_oast.py` |
| G-20 | Adaptive scheduling | PARTIAL | `apex/planning.py` | Planner exists for dispatch decisions; no central budget/priority scheduler with explanations. | Inflexible caps; duplicate tests possible. | Central scheduling policy with budget split and skip reasons. | Scheduler output explains each selected/skipped test. | `tests/test_scheduler.py` |
| G-21 | HTTP/2 and protocol testing | CONFIRMED | `apex/core/client.py` (httpx defaults) | No HTTP/2 negotiation or protocol test module. | Missing protocol-depth coverage; claims of HTTP/3 support would be false. | Optional HTTP/2; separate protocol-testing docs and tests. | HTTP/2 negotiated where server supports it; no unverified HTTP/3 claim. | `tests/test_protocol.py` |
| G-22 | Benchmark | PARTIAL | `docs/BENCHMARK_REPORT.md` (lab fixtures only) | No real third-party targets installed in this environment. | No real-world precision/recall numbers. | Benchmark harness with vulnerable and clean targets, FP/FN measurement. | Harness runs against each target and records FP/FN per class. | `scripts/benchmark_apex.py` |

## 3. Confirmed defects to fix first (foundation, per Part 2)

1. G-11 coverage: heuristic must not count as executed (confirmed in `apex/web/active.py::check_ssrf` and `apex/quality.py`).
2. G-10 outcomes: no NEGATIVE/INCONCLUSIVE/BLOCKED/NOT_TESTED/ERROR per test (confirmed by the State set and `ScanContext.mark`).
3. G-03 SQLi: only error signatures exist; no differential engine (confirmed by grep in `apex/web/active.py`).
4. G-13 identity isolation: single client/jar per scan (confirmed by `ScanContext` in `apex/core/context.py`).
5. G-12 error classification: no 429/503/WAF classification (confirmed by absence in `apex/core/client.py`).

## 4. Safety invariants to preserve

- Scope checks before every request, including redirects and browser subresources.
- Budget never bypassed; negative values rejected; zero means no requests.
- Safe-method-only automatic retries; no state-changing retries.
- No credential attacks, guessing, exfiltration or destructive actions.
- OAST/SSRF/XXE use callbacks, never internal network scanning or file reads.
- LAB_ONLY stays lab-gated; it is never silently promoted to production-active.

## 5. Honest statement

This document records gaps found in a code review. It does not claim detection parity with commercial tools. Any future comparison must be independent, reproducible and use the same targets and settings.
