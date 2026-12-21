# Pre-release quality report

Mission: APEX 2.0 engineering mission (prompt phases 0–22 + section 22 code audit + section 23 documentation).

Date of the final test runs: 2026-12-21.
Environment: Linux sandbox, Python 3.12.3 (project `.venv`), SQLite, no Docker, no Playwright/Chromium.

## A. Work delivered in this session

### Foundation
- `apex/core/network_policy.py` (new): single `NetworkPolicy` used by the HTTP client for every request and redirect hop. Resolves hostnames once when IP constraints/CNAME checks apply, validates every IPv4/IPv6 answer against allowed and excluded CIDRs, refuses mixed answers, fails closed on DNS errors, optional CNAME chain check, pins the validated IP with original `Host` header and TLS SNI hostname.
- `apex/core/client.py`: policy integration, 429/503 marking with `Retry-After`, bounded safe-method retries, per-host circuit breaker (`TargetThrottled`), POST -> GET on 301/302/303 with body dropped (307/308 keep method/body), `add_cookies`.
- `apex/core/registry.py`, `context.py`, `store.py`: test outcome vocabulary (`TestRun.outcome`, `outcome_for_status`), `inconclusive` counted separately in coverage, unknown statuses as `not_run` gaps, persisted outputs carry outcome, insertion-point and OAST availability state.
- `apex/web/insertions.py` integrated into `scanner.m_crawl` and appmap summary (normalised insertion points: query, form, json, nested json, xml, xml_attr, multipart, cookie, header, path). Existing 27 tests.

### Authentication / identity isolation
- `apex/web/identity.py` (new): one isolated `ScopedClient`/cookie jar/session per identity, CSRF-aware form login, positive-marker authentication verification, expiry detection, safe-method-only reauthentication, metadata-only history, secrets cleared on close.
- `apex/web/api_authz.py`: identity sessions with shared scan budget; BOLA login failure -> inconclusive; sessions closed after module.
- Lab `/login`, `/account`, `/whoami` and session-cookie API auth.

### OAST
- `apex/oast/` (new): token allocation (32 lowercase alphanumeric chars), local loopback HTTP + UDP DNS callback server, dedupe, TTL/retention, exact-token correlation, unattributed callbacks, explicit local-only availability, no public DNS provider.
- `apex/scanner.py` provider lifecycle; `WEB-SSRF-002` (CORR policy) OAST-confirmed SSRF check with INCONCLUSIVE on no callback and BLOCKED without provider.

### Detection upgrades
- `apex/web/sqli.py` (new): error fingerprinting, Boolean differential with quote-only control and material-diff threshold, paired timing with jitter gate and inconclusive-on-unstable; delegated from `checks.check_sqli_indicator`.
- `apex/web/xss.py` (new): reflection context classifier (html_text, attribute, url_attribute, script, style, comment, rcdata, tag, encoded) integrated into `check_reflection`; encoded reflections ignored.
- `check_open_redirect`: four payload families, bounded in-scope chain following, browser backslash normalisation, final off-host destination reported without requesting it.
- `check_cors`: arbitrary origins with GET + preflight evidence, null-origin two-signal finding, operator-supplied trusted-origin confusion variants; observation states data exposure is not established from headers alone.
- `check_exposure`: random-path GET soft-404 baseline and body similarity, no Content-Length reliance, HEAD+GET independent evidence.

### Bugs found and fixed
See `docs/APEX_BUG_TRACKER.md` (AX2-001 … AX2-014 fixed and verified; AX2-015 … AX2-018 open limitations). The previous pass's bugs A1, A2, B1, C1, D1, E1, F1, G1 remain fixed:
- A1/A2 bounded streaming reads and incomplete-stream detection (`tests/test_client_streaming.py`).
- B1 negative/zero request budget (`tests/test_budget_config.py`).
- C1 HTTPX timeout classification in orchestrator (`tests/test_core.py`).
- D1 bounded safe-method retries (`tests/test_client_retries.py`).
- E1 root discovery recovery (`tests/test_root_discovery.py`).
- F1 `APEX_REQUEST_TIMEOUT` env reading and validation (`tests/test_budget_config.py`).
- G1 resolved IP scope check (`tests/test_dns_scope.py`), superseded/extended by AX2-001 `NetworkPolicy`.

## B. Test execution history

Full-suite runs after the final code change (`cd repo/apex-platform && .venv/bin/python -m pytest -q`), five consecutive runs:

| Run | Result | Time | Exit |
|---|---|---:|---|
| 1 | 626 passed, 7 skipped, 13 warnings | 504.67 s | not captured (summary shows 0 failed) |
| 2 | 626 passed, 7 skipped, 13 warnings | 503.09 s | not captured (summary shows 0 failed) |
| 3 | 626 passed, 7 skipped, 13 warnings | 500.79 s | 0 |
| 4 | 626 passed, 7 skipped, 13 warnings | 500.59 s | 0 |
| 5 | 626 passed, 7 skipped, 13 warnings | 497.78 s | 0 |
| post-fix | 633 passed, 7 skipped, 13 warnings | 502.49 s | 0 |

The post-fix run is the full-suite run after the AX2-016 throttle-verdict change. Details and targeted test outputs: `docs/APEX_REGRESSION_RESULTS.md`.

New tests added this session (77): `test_network_policy.py` (9), `test_throttle_handling.py` (16), `test_outcomes.py` (7), `test_oast.py` (12), `test_oast_integration.py` (3), `test_identity_isolation.py` (10), `test_sqli.py` (6), `test_detection_upgrades.py` (10), `test_http_semantics.py` (4). `test_insertion_points.py` (27, prior uncommitted) is included in the full runs.

Environment prerequisites: optional extras `[dev,pdf,docx,grpc]` plus `pypdf` are required for the full suite; without them 2 failures and 30 errors occur from missing optional modules. The 13 warnings are pre-existing TLS deprecation warnings.

## C. Documentation set (section 23)

Created/updated: `APEX_2_INITIAL_AUDIT.md`, `APEX_2_ARCHITECTURE.md`, `APEX_APPLICATION_INTELLIGENCE.md`, `APEX_NETWORK_SECURITY.md`, `APEX_INSERTION_POINT_ENGINE.md`, `APEX_AUTHENTICATION.md`, `APEX_BROWSER_EXPLORATION.md`, `APEX_OAST.md`, `APEX_DETECTION_METHODS.md`, `APEX_AUTHORIZATION_INTELLIGENCE.md`, `APEX_ATTACK_PATHS.md`, `APEX_BENCHMARKS.md`, `APEX_SECURITY_MODEL.md`, this report; audit set: `APEX_CODE_AUDIT_INVENTORY.md`, `APEX_LINE_BY_LINE_CODE_AUDIT.md`, `APEX_BUG_TRACKER.md`, `APEX_SECURITY_CODE_REVIEW.md`, `APEX_DEBUGGING_RESULTS.md`, `APEX_REGRESSION_RESULTS.md`.

## D. Not implemented / not verified (honest status)

| Item | Status |
|---|---|
| Browser exploration (Playwright/Chromium) | NOT VERIFIED; Playwright not installed, no egress proxy, no per-identity contexts |
| XXE OAST confirmation | NOT IMPLEMENTED |
| Blind SQLi via OAST | NOT IMPLEMENTED |
| XSS execution confirmation | NOT IMPLEMENTED (reflection context only) |
| Public/remote OAST with DNS delegation | NOT IMPLEMENTED (local loopback provider only) |
| HTTP/2, HTTP/3 | NOT IMPLEMENTED (HTTP/1.1 tested) |
| Attack-path engine | Partial (composed, non-validating) |
| Business-logic state machine | NOT IMPLEMENTED |
| Scheduler with per-category explanations | NOT IMPLEMENTED |
| Plugin example and containment | NOT IMPLEMENTED (plugins are unsandboxed Python) |
| Throttled verdict propagation in all detectors | DONE for check runs: per-task throttle accounting converts zero-finding executed/not-applicable runs to INCONCLUSIVE; guarded checks record INCONCLUSIVE when `TargetThrottled` propagates (tested in `test_throttle_handling.py`) |
| PostgreSQL | NOT TESTED (SQLite only) |
| Real benchmark targets (Juice Shop, crAPI, WebGoat, DVWA, OWASP Benchmark) | NOT RUN; lab-only evidence |
| Worker isolation / crash recovery | NOT TESTED this session (existing partial implementation) |
| Full line-by-line audit (section 22) | INCOMPLETE: 32 files reviewed this session, 471 of 517 files `NOT_STARTED`; 14 docs updated |

## E. Final release decision

**NOT READY**

Reasons:
1. The section 22 audit is a required deliverable and is incomplete: the majority of first-party files have no line-by-line review in this mission, and the audit is explicitly marked INCOMPLETE.
2. Required APEX 2.0 capabilities are not implemented or not verified: browser exploration with enforced egress, public/remote OAST, OAST-based XXE and blind SQLi, attack-path engine, business-logic state machine, plugin containment, HTTP/2.
3. External validation is missing: PostgreSQL, real benchmark targets, worker recovery. Only local lab/synthetic tests and the five green full-suite runs exist.

What is verified: the foundation, outcome/coverage, OAST local infrastructure, identity isolation, SQLi differential engine, XSS context classification, SSRF OAST rule, and upgraded open-redirect/CORS/exposure checks are implemented and pass targeted tests and five consecutive full-suite runs (626 passed, 7 skipped, 0 failed each time). No claim of "bug-free" or "perfect" is made.
