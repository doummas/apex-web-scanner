# APEX detection methods

Status of each detection method in the current tree. "Implemented" means code plus tests exist in this repository; it does not mean real-target precision/recall is known.

## 1. SQL injection (`apex/web/sqli.py`, rule `WEB-SQLI-001`)

- Candidate discovery through insertion points; cap 20 candidates, `sqli_timing_candidates` (default 2) for timing.
- **Error-based:** inject quote and quote-comment payloads, compare against a clean control; match response differences with DB error fingerprints (`SQL_ERROR_SIGS`: MySQL, PostgreSQL, MSSQL, Oracle, SQLite, generic ODBC/DAO). A difference that shows no known error fingerprint is not counted as error evidence. Rule state is **POTENTIAL** under the existing HEUR policy; an error signature never confirms injection.
- **Boolean-based:** tautology vs contradiction vs quote-only control; materiality threshold on normalised response similarity (`_MATERIAL_DIFF=0.93`); two rounds; requires a difference that is reproduced and not explained by the quote-only control. Evidence describes the differential; state governed by catalogue policy.
- **Timing-based:** pairwise measurement (baseline / quote-only control / sleep payload), 3 rounds each; jitter and control-latency gates; default `sqli_sleep_seconds=2.0`; database sleep syntaxes are tried; if control timings are unstable or missing, the result is `inconclusive` rather than a finding or a clean negative. Lab `/delay` caps emulated sleep at 1.0 s and the engine calibrates to the configured delay.
- **No injection:** run marked executed/NEGATIVE (zero findings) with detail listing candidates tested.
- Not implemented: OAST-based blind SQLi, stacked query/time extraction, WAF-bypass payload packs, PostgreSQL-specific tests (but DB error fingerprints are DB-agnostic).

## 2. Reflected XSS (`apex/web/xss.py`, rule `WEB-XSS-001`)

- Reflection probe places a unique random marker containing `<marker>`, quotes and angle brackets; only raw reflections are reported (encoded reflections are classified `encoded` and skipped).
- Contexts classified: `html_text`, `attribute` (attribute name recorded), `url_attribute`, `script`, `style`, `comment`, `rcdata`, `tag`, `encoded`; per-occurrence `executable_potential` and summary counts (`classify_reflection`, `classify_occurrence`, `summarize_contexts`).
- Evidence includes context summary and `context:<kind>` tags plus confidence (`medium` when an executable context is proven, `low` otherwise) in `quality_context`.
- State remains POTENTIAL (reflection alone does not prove script execution). Browser execution confirmation is NOT implemented.

## 3. SSRF (`apex/web/active.py`, rules `WEB-SSRF-001` and `WEB-SSRF-002`)

- `WEB-SSRF-001`: parameter-name heuristic on GET endpoints, POTENTIAL/LOW.
- `WEB-SSRF-002` (CORR policy): unique OAST token URL injected into URL-like parameters; confirmed only by an exact-token callback recorded by the provider; requires two independent evidence items (HTTP exchange + callback). No callback -> INCONCLUSIVE; no provider -> BLOCKED. The local provider proves callbacks to loopback only.
- Not implemented: cloud metadata target probes, redirect-based SSRF chains, public DNS OAST.

## 4. XXE (`apex/web/active.py`)

- Internal entity expansion only, on XML-like requests/parameters that are actually reachable; no external entity loading or OAST callback. External/OAST XXE NOT implemented. Absence of a finding is not proof of safety.

## 5. Open redirect (`apex/web/checks.py::check_open_redirect`, `WEB-REDIR-001`)

- Redirect-style GET parameters get four payload families: absolute host, protocol-relative (`//host`), backslash (`/\host`), userinfo prefix.
- In-scope redirect hops are followed up to 5 with per-hop scope validation; the Location is resolved with browser normalisation (backslash -> slash); an off-host final destination is reported without requesting it. Evidence includes status, Location, final destination, hop count and visited chain.
- Clean lab control rejects backslash targets and produces no finding.

## 6. CORS (`apex/web/checks.py::check_cors`, `WEB-CORS-001`)

- Arbitrary origins (two hosts) with credentials: GET + OPTIONS preflight evidence, 2 independent keys, CONFIRMED; finding text says data exposure is not established from headers alone.
- `Origin: null` reflected with credentials: separate finding only when both GET and preflight agree.
- Parser-confusion variants for operator-supplied allowed origin (`cors_allowed_origin`): suffix/prefixt/trailing-dot/uppercase variants; subject to the same two-signal rule; not reported unless the server reflects them.
- Wildcard or reflection without credentials: not reported.

## 7. Sensitive exposure (`apex/web/checks.py::check_exposure`, `WEB-EXPOSE-001`)

- Two random-path GET requests establish a soft-404 baseline (body + content type).
- For each sensitive path: HEAD must be 200 and content type compatible with the path's expected type; HEAD body length must be non-zero and must not equal an identical GET body (no HEAD/GET length reflections); GET must be 200, type compatible, and its body must differ materially from the random-path baseline (similarity check; missing Content-Length is irrelevant because bodies are compared). Two independent evidence keys `head` and `get` confirm; content is returned capped for evidence and not interpreted.
- Soft-404 catch-all targets produce no findings and mark the soft-404 baseline in the run detail.

## 8. Path traversal and other checks

- Path traversal: normalised-path response differential on file-like parameters (existing `WEB-PATH-001`), bounded payload set.
- Request smuggling (`WEB-SMUG-001`): LAB_ONLY, raw socket loopback only, CL+TE acceptance probe; never claims desynchronisation.
- Security headers, TLS, cookies, mixed content, JS secrets, WordPress, API (GraphQL, WebSocket Origin handshake, gRPC), VPI rules: existing behaviour, covered by existing tests; see `docs/PRE_RELEASE_QUALITY_REPORT.md`.

## 9. Evidence and confidence rules (all detectors)

- Evidence carries `kind`, `summary`, `detail`, `source`, `independent_key`; rules with CORR policy require two distinct independent keys (`registry.confirm_policy`).
- Quality gates (`apex/core/findings.py::apply_quality_gate`) cap unconfirmed CONFIRMED to POTENTIAL when baseline/control conditions are not met; tests assert no downgrade errors.
- Test outcome vocabulary: executed+findings -> CONFIRMED/POTENTIAL; executed+no findings -> NEGATIVE; inconclusive -> INCONCLUSIVE; blocked -> BLOCKED; not run -> NOT_TESTED/NOT_RUN.
- Throttling: a 429/503 signal during a test's own probes makes a zero-finding run INCONCLUSIVE, never NEGATIVE (`ScanContext.note_throttle` + `mark`). Checks that raise `TargetThrottled` are run through `ScanContext.guarded` and also record INCONCLUSIVE.
