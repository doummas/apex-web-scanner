# Pre-release quality report

Mission: APEX final bug elimination, reliability and pre-launch certification.

Date of the final test run: 2026-12-20.
Environment: Linux sandbox, Python 3.12.3 (project `.venv`), SQLite, no Docker.

## A. Bugs discovered

| ID | Severity | File / function | Root cause | Impact | Fix | Regression test |
|---|---|---|---|---|---|---|
| A1 | High | `apex/core/client.py` - `ScopedClient.request` / `_send_and_read` | The response body was read via `r.content[:max_body]`, so the whole body was downloaded into memory before truncation; a truncated body looked like a complete response. | Unbounded memory use on large responses; partial bodies could be mistaken for complete evidence. | Bodies are now streamed with `client.send(..., stream=True)`; at most `max_body` decoded bytes are retained; `Resp.truncated` and `Resp.stream_error` record cut or failed streams; the response is closed in a `finally`. Compressed bodies are capped on decoded size, so decompression bombs are bounded. | `tests/test_client_streaming.py` (normal, empty, large, compressed, incomplete, slow, cancellation) |
| A2 | Medium | `apex/core/client.py` - `_send_and_read` | A stream that ended early was reported as complete even when `Content-Length` said otherwise. | Incomplete evidence treated as complete. | After the stream ends, the received byte count is compared with `Content-Length`; a mismatch marks the response `truncated`. | `tests/test_client_streaming.py::test_stream_incomplete_response_detected_via_content_length` |
| B1 | High | `apex/core/budget.py` - `ResourceBudget.__init__` / `acquire`; `apex/core/scope.py` - `Scope._validate` | A negative `max_requests_per_target` was clamped to 0 and became "unlimited"; zero also meant unlimited. | A negative budget silently disabled the request limit. | Negative values are rejected with `ValueError`; zero now means "no requests allowed". | `tests/test_budget_config.py` (negative rejection, zero blocks all, exact-limit exhaustion) |
| C1 | Medium | `apex/core/orchestrator.py` - `run_one` | `httpx.ReadTimeout`, `httpx.ConnectTimeout` and other HTTPX timeout errors fell into the generic exception handler, so timeout failures were not recorded as structured module errors. | Timeouts were reported like any other module error; the exception type and target/module context were lost. | A dedicated `except httpx.TimeoutException` branch records the original exception type plus module and target, and marks the module `failed`. | `tests/test_core.py::test_orchestrator_classifies_httpx_timeout` |
| D1 | Medium | `apex/core/client.py` - `request` | No bounded retry mechanism existed. | Transient safe-method failures failed the request immediately. | Safe methods (GET, HEAD, OPTIONS) retry transient timeout/network/protocol errors up to 3 times with exponential backoff and jitter; state-changing methods are never retried; permanent DNS/`ConnectError` failures are not retried. | `tests/test_client_retries.py` (retry then succeed, POST not retried, bounded retries) |
| E1 | Medium | `apex/scanner.py` - `_ensure_root` | A failed root-page request propagated immediately with no recovery and no record. | One bad root request destroyed all root-dependent discovery without an explicit record. | Root discovery retries transient transport errors with bounded backoff (default 3 attempts), records the final failure in `ctx.shared["root_error"]`, and re-raises the original exception. | `tests/test_root_discovery.py` (recovers from transient error; records error when all attempts fail) |
| F1 | Medium | `apex/config.py` - `Settings.from_env` / field validators | `APEX_REQUEST_TIMEOUT` was not read; `request_timeout` had no validation. | The request timeout could not be configured through the environment and invalid values were accepted. | The env mapping now includes `APEX_REQUEST_TIMEOUT`; a validator requires a positive number. | `tests/test_budget_config.py::test_settings_request_timeout_from_env`, `test_settings_request_timeout_invalid` |
| G1 | Medium | `apex/core/client.py` - `_check_destination_ips` | DNS resolution was not checked against authorized scope CIDRs, so a hostname could resolve to an address outside scope. | A request could be sent to an out-of-scope resolved IP. | When the scope defines allow CIDRs, the destination hostname is resolved and any resolved IP outside the authorized CIDRs raises `OutOfScope` before the request. | `tests/test_dns_scope.py` (refuses out-of-scope resolved IP; allows authorized loopback) |

## B. Test execution history

Final full-suite run (after installing the optional test dependencies reportlab, python-docx, grpcio and pypdf):

- Command: `.venv/bin/python -m pytest -q`
- Environment: Python 3.12.3, project `.venv`, Linux, SQLite
- Result: 529 passed, 7 skipped, 0 failed, exit code 0 (264.36 s)
- Targeted runs for the fixed defects:
  - `tests/test_client_streaming.py`: 7 passed
  - `tests/test_budget_config.py`: 7 passed
  - `tests/test_client_retries.py`: 3 passed
  - `tests/test_dns_scope.py`: 2 passed
  - `tests/test_root_discovery.py`: 2 passed
  - `tests/test_core.py -k "orchestrator or timeout"`: 4 passed
- Syntax audit:
  - Python: 200 files checked with `py_compile`; 0 failures
  - JavaScript: 13 files checked with `node --check`; 0 failures
  - YAML: 20 files checked; 2 files are multi-document YAML (valid YAML)
  - JSON: 42 files checked; 0 failures
- Import audit: all `apex.*` modules import without errors.

## C. Performance results

- No soak or memory measurement was performed in this session.
- By construction, the streaming reader retains at most `max_body` decoded bytes per response, so large or highly compressible responses no longer force the full body into memory.
- The full test suite ran in 264.36 s.

## D. Remaining limitations

- Playwright is not installed, so browser-based exploration tests could not run; `apex/web/browser.py` still reports the engine as unvalidated.
- PostgreSQL is not tested; only SQLite was used.
- Real benchmark targets (OWASP Juice Shop, crAPI, WebGoat) are not installed; no real-target precision/recall numbers are claimed.
- JS undefined-reference audit was not performed (only syntax check with `node --check`).
- The broad logic audit (section 3 of the mission) was limited to the changed code paths and the modules listed in the assessment doc.

## E. Final release decision

**NOT READY**

All known critical and high severity defects (A1, B1) are fixed with regression tests, and the full suite passes (529 passed, 7 skipped, 0 failed). Release is still blocked because mandatory release integrations are unverified: browser exploration (Playwright absent), PostgreSQL, and the real-target benchmark (Juice Shop, crAPI, WebGoat not installed).
