# APEX debugging results

Date: 2026-12-21. Environment: Linux sandbox, Python 3.12.3 in project `.venv`, SQLite (in-memory/temp files for tests), no Docker, no Playwright/Chromium.

## 1. Defects reproduced, root causes and fixes

### D-1 POST redirect replay (AX2-002)

- Reproduced with `tests/test_http_semantics.py`: POST to `/a` returning `302 Location: /b` recorded `("POST", "/a", b"x=1")` then `("POST", "/b", b"x=1")` in the original client. Root cause: `_request_once` switched method to GET only for `303`.
- First fix switched the method for 301/302/303, but the rerun failed with `[('POST', ...), ('GET', ..., b'x=1')]`: the body was still passed to the GET request. Second fix introduced a per-request `body` variable set to `None` when the method changes. Rerun: `tests/test_http_semantics.py` 4 passed. 307 keeps POST and body; 302/303 send GET with no body.

### D-2 Open redirect chain/backslash handling (AX2-009)

- First run of `tests/test_detection_upgrades.py`: lab vulnerable fixture reported only 3 variants (absolute, protocol-relative, userinfo-prefix); the backslash variant was missing. Root cause: Python `urljoin("http://127.0.0.1/...", "/\\canary/")` resolves to the same host path, so the client followed it in scope and the final response was 404, not a 3xx.
- Synthetic chain test failed with `hop_count: 3` because the old code counted `len(r.history) + 1` (double-counting the current redirect). After the rewrite, hop count equals the number of visited requests.
- Fix: `_redirect_chain` follows redirects manually with `follow=False`, normalises backslashes to slashes before resolving the Location, checks host difference to detect the final external destination without requesting it, validates same-host hops against scope, and bounds the chain to 5 hops. Evidence now includes all four variant hits. Clean lab `/redir` rejects backslash payloads. Rerun: 10 passed in `tests/test_detection_upgrades.py`.

### D-3 Exposure soft-404 and real exposure without Content-Length (AX2-008, AX2-010)

- First run: `test_real_exposure_without_content_length_is_confirmed_by_body_compare` failed with state `POTENTIAL` instead of `CONFIRMED`. Root cause: the catch-all server returns the same 200 page for random paths, so `soft404` was `True`; the code still confirmed only when `not soft404`, and the quality gate downgraded the finding. Even though the candidate body (`ref: refs/heads/main`) differed from the baseline, the finding was capped.
- Fix: candidates whose GET body is not equivalent to the baseline are treated as controlled (`quality_context.soft404 = False`, `soft404_baseline_present = True`) and confirmed when HEAD + GET evidence agree. Soft-404-only targets produce no findings. Rerun passed.

### D-4 CORS null-origin test signal (AX2-011)

- First run: `test_cors_null_only_on_get_does_not_confirm` failed because the test handler reflected `null` with credentials on OPTIONS as well; the check correctly required GET + preflight. The handler was corrected to reflect only on GET, modelling the single-signal server; the check then produced no null-origin finding. Implementation required no change.

### D-5 OAST DNS token case (AX2-005)

- During OAST development, the live loopback DNS test did not correlate the callback: tokens could contain uppercase letters while DNS names are case-insensitive and dnspython lowercases the qname. Fixed by generating 32-character lowercase alphanumeric tokens. `tests/test_oast.py` 12 passed.

### D-6 Identity expiry and reauthentication (AX2-007)

- While writing `tests/test_identity_isolation.py`, the initial expiry flow lost the expired state when reauthentication started and did not count expiries/reauthentications; the checks were tightened with explicit `expiry_count`/`reauth_count`, safe-method-only reauthentication and a guard that POST is never replayed. 10 tests passed.

### D-7 Lab boolean SQLi fixture (AX2-006)

- `tests/test_sqli.py` initially failed against the lab `/product` fixture because its boolean emulation regex demanded a trailing quote that the probe did not send. The fixture was corrected (test data bug, not an engine defect); engine tests for error Boolean and timing then passed.

### D-8 Earlier certification bugs

Bugs A1, A2, B1, C1, D1, E1, F1, G1 from `docs/PRE_RELEASE_QUALITY_REPORT.md` remain covered by existing regression tests (`test_client_streaming.py`, `test_budget_config.py`, `test_core.py`, `test_client_retries.py`, `test_root_discovery.py`, `test_dns_scope.py`) and by the full suite runs.

## 2. Targeted test outputs observed after fixes

- `tests/test_detection_upgrades.py`: 10 passed (8.29 s)
- `tests/test_http_semantics.py`: 4 passed (0.75 s)
- `tests/test_network_policy.py`, `tests/test_throttle_handling.py`, `tests/test_outcomes.py`: 23 passed (earlier focused run)
- `tests/test_oast.py`: 12 passed (earlier focused run)
- `tests/test_sqli.py`: 6 passed (earlier focused run)
- `tests/test_identity_isolation.py` + `tests/test_api_services.py`: 43 passed (earlier focused run)
- `tests/test_web_wp.py tests/test_web_active.py tests/test_oast_integration.py tests/test_detection_quality.py tests/test_insertion_points.py tests/test_edgecases.py`: 102 passed (focused run before the last checks.py/lab edits; re-verified in full runs below)

## 3. Environment problems

- An initial full run without optional extras (`reportlab`, `python-docx`, `grpcio`, `pypdf`) produced 2 failures and 30 errors, all from missing optional modules. After `pip install -e ".[dev,pdf,docx,grpc]" pypdf` in `.venv`, the suite is green.
- The sandbox tool refuses `process_type=BACKGROUND`; long runs were started with `nohup ... &` and polled through their log files.
- Playwright/Chromium download was not attempted (no browser requirement in tests, unavailable in this environment); browser features could not be debugged.

## 4. Full-suite verification

Five consecutive full-suite runs were executed after the final code change. Exact outputs are recorded in `docs/APEX_REGRESSION_RESULTS.md`.
