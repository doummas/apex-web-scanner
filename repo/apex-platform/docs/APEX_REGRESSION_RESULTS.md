# APEX regression results

Date: 2026-12-21. Environment: Linux sandbox, Python 3.12.3 in `repo/apex-platform/.venv`, SQLite, no Docker, no Playwright/Chromium.

## 1. Five consecutive full-suite runs (after the final code change)

Command for each run:

```bash
cd repo/apex-platform
.venv/bin/python -m pytest -q
```

| Run | Summary output (observed) | Wall time | Exit code |
|---|---|---:|---|
| 1 | `626 passed, 7 skipped, 13 warnings` | 504.67 s | not captured (log has no EXIT marker; summary shows 0 failed) |
| 2 | `626 passed, 7 skipped, 13 warnings` | 503.09 s | not captured (log has no EXIT marker; summary shows 0 failed) |
| 3 | `626 passed, 7 skipped, 13 warnings` | 500.79 s | 0 (`EXIT:0` in log) |
| 4 | `626 passed, 7 skipped, 13 warnings` | 500.59 s | 0 (`EXIT:0` in log) |
| 5 | `626 passed, 7 skipped, 13 warnings` | 497.78 s | 0 (`EXIT:0` in log) |

- Zero failures and zero errors in all five runs. 7 tests are skipped by design (platform/browser/tool-dependent skips present in the existing suite; skipped test names were not individually re-audited in this session).
- Run 1 and run 2 were launched without an `EXIT:$?` capture, so only their pytest summary line proves the result; runs 3–5 captured `EXIT:0`.
- One earlier attempt at run 3 was terminated by the sandbox command timeout's process-group cleanup before finishing (no summary, no EXIT marker). It was discarded and run 3 was restarted detached with `setsid`; the table lists the completed run.
- Warnings (13) are pre-existing: `ssl.TLSVersion.TLSv1_1` deprecation in `apex/recon/tls_intel.py` and related TLS/cryptography deprecations from existing tests. They are not failures.
- No code, test or configuration file was changed between runs 1 and 5. Only documentation files were written after run 5.

### 1a. Full run after the AX2-016 throttle-verdict fix

| Run | Summary output (observed) | Wall time | Exit code |
|---|---|---:|---|
| post-fix | `633 passed, 7 skipped, 13 warnings` | 502.49 s | 0 (`EXIT:0` in `/tmp/apex_fix_full.log`) |

- Seven tests were added to `tests/test_throttle_handling.py` (9 -> 16): throttle observer wiring, executed-zero-finding -> INCONCLUSIVE, findings not demoted, per-task isolation, guarded reflection and SSTI checks, clean probe stays NEGATIVE.
- This run is the only full-suite run after the throttle-verdict change. The five-run table above belongs to the earlier code state.

## 2. Targeted test runs in this session (observed)

| Command / tests | Result |
|---|---|
| `tests/test_network_policy.py tests/test_throttle_handling.py tests/test_outcomes.py` | 23 passed |
| `tests/test_oast.py` | 12 passed |
| `tests/test_identity_isolation.py` + `tests/test_api_services.py` | 43 passed |
| `tests/test_sqli.py` | 6 passed |
| `tests/test_insertion_points.py` | 27 passed |
| `tests/test_web_wp.py tests/test_web_active.py tests/test_oast_integration.py tests/test_detection_quality.py tests/test_insertion_points.py tests/test_edgecases.py` | 102 passed (before final checks.py/lab edits; re-covered by full runs) |
| `tests/test_detection_upgrades.py` (final) | 10 passed (8.29 s) |
| `tests/test_http_semantics.py` (final) | 4 passed (0.75 s) |

Total test count: 633 passed + 7 skipped = 640 collected tests (post-fix full run).

## 3. Test suite composition change

- Tests before this session (previous certification report): 529 passed, 7 skipped.
- Added tests this session: 77 tests across `test_network_policy.py` (9), `test_throttle_handling.py` (16; 7 added by the throttle-verdict fix), `test_outcomes.py` (7), `test_oast.py` (12), `test_oast_integration.py` (3), `test_identity_isolation.py` (10), `test_sqli.py` (6), `test_detection_upgrades.py` (10), `test_http_semantics.py` (4). Plus `test_insertion_points.py` (27) from the uncommitted prior review was present at session start and is verified as part of the full suite. 529 + 77 + 27 = 633.

## 4. Environment prerequisites

- Optional dependencies must be installed for the full suite: `.venv/bin/pip install -e ".[dev,pdf,docx,grpc]" pypdf` (reportlab, python-docx, grpcio, pypdf). Without them the suite reports 2 failures and 30 errors from missing optional modules.
- Playwright/Chromium is not installed; browser tests are skipped/unavailable.
- PostgreSQL is not available; only SQLite is exercised.
- Real benchmark targets (Juice Shop, crAPI, WebGoat, DVWA, OWASP Benchmark, WAVSEP) are not available; no real-target measurements were made.

## 5. Not covered by these runs

- Browser exploration, PostgreSQL, HTTP/2, real third-party targets, plugin isolation, worker crash recovery, multi-process scans.
- The 633 passing tests exercise the test suite's own scope; they do not replace the incomplete line-by-line audit of all 517 first-party files (471 files `NOT_STARTED` in `APEX_CODE_AUDIT_INVENTORY.md`).

## 6. Attack-path engine run (observed)

| Run | Summary output (observed) | Wall time | Exit code |
|---|---|---:|---|
| full suite after attack-path work | `644 passed, 7 skipped, 13 warnings` | 503.18 s | 0 (`EXIT:0`) |
| `tests/test_attack_paths.py tests/test_core.py` | 36 passed | 1.84 s | 0 |

- Added `tests/test_attack_paths.py` (11 tests): empty input, same-host chaining, weakest-state inheritance, all-confirmed paths, host separation, exclusion of informational/research/rejected findings, determinism, context store integration, module marking, profile wiring, and persistence of `attack_paths` in scan state.
- Registered `PATH-CHAIN-001` (PASSIVE) and the scan-as-code `attack_paths` module metadata.
- The engine sends no requests; paths are compositions of CONFIRMED/POTENTIAL findings only. Interactive validation, exploitation and reporting renderers are not implemented.
