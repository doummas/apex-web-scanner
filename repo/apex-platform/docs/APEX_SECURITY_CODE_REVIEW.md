# APEX security code review

Scope: security-relevant code changed or added in this session, plus direct interactions with existing security controls. This is not a review of the whole code base (see `APEX_LINE_BY_LINE_CODE_AUDIT.md` for coverage).

## 1. Controls reviewed and verdicts

| Area | What was checked | Verdict |
|---|---|---|
| Scope enforcement | `Scope.check_url` is called in `ScopedClient._guard`, again in `NetworkPolicy.validate_destination`, and for each redirect hop in `_request_once` and `_redirect_chain`; tests cover out-of-scope redirects and identity session scope. | OK for HTTPX transport |
| Resolved destination policy | All resolved A/AAAA answers validated against allowed and excluded CIDRs; mixed answers refused; DNS failure fails closed when IP constraints exist; optional CNAME chain check refuses excluded targets; validated IP pinned while Host header and SNI keep the original hostname. | OK for HTTPX; NOT applied to browser traffic or raw-socket lab probes (lab-only, loopback) |
| Redirect handling | Manual loop re-validates each hop; max redirects bounded; POST switched to GET for 301/302/303 with body dropped; 307/308 keep method; no retry of non-safe methods; regression tests. | OK |
| Budget / DoS bounds | Every attempt and retry acquires budget inside `_guard`; negative budget rejected; zero blocks all requests; redirect hops bounded; OAST store bounded (allocations, events); identity history bounded; insertion points capped (400), JSON depth 8/array slice 20; timing SQLi candidates limited and sleep option bounded. | OK for reviewed paths |
| OAST callback server | Binds loopback only, raises on non-loopback; random 32-char lowercase alnum tokens (about 165 bits); unknown/expired tokens recorded as unattributed and never correlated; events bounded and expired; request bodies not stored; no payload logging; thread-safe store; DNS answers loopback A / NXDOMAIN otherwise. | OK for local-only use; residual risk R1 |
| Identity sessions | Separate client + cookie jar per identity; shared scan budget; CSRF hidden field + cookie handling; login verified with positive markers; failures and HTTP 200 login pages not treated as success; reauth only for safe methods with one replay; history metadata only (no query/header/body/cookies); passwords cleared on close; secrets absent from stored scan state and findings verified by test. | OK for tested paths |
| SQL injection engine | Fixed payload literals + random per-probe markers; clean control and quote-only control; material similarity threshold; paired timing with jitter gate and inconclusive-on-unstable; no result based on a single uncontrolled differential; no error-signature confirmation. | OK; residual risk R3 (timing payload load on real targets, bounded) |
| XSS reflection | Probe is a random marker with angle brackets/quotes; HTML-encoded reflections classified and skipped; contexts classified; finding state remains POTENTIAL (reflection not execution); evidence redacted. | OK |
| Open redirect | Off-host destination reported, never requested; only redirect-style GET params; chain bounded and each in-scope hop validated; evidence shows chain. | OK |
| CORS | No cookies/credentials from scan identities are sent to attacker origins; the check sends `Origin` headers only on requests to the target itself. Findings state data exposure is not established from headers alone. | OK |
| Exposure | Fixed sensitive path list only; GET/HEAD to target itself; bodies capped by `ScopedClient.max_body`; soft-404 baseline from two random paths; no path traversal outside the target. | OK |
| Secrets / redaction | `findings.redact` applied to evidence; BOLA/XSS/SSRF/CORS findings avoid echoing secrets; identity history scrubbed; stored options exclude identities; OAST availability stored without tokens. | OK |
| Lab fixtures and `/fetch` | `/fetch` performs an HTTP request only for `http://127.0.0.1`/`localhost` targets (synthetic SSRF emulation for local OAST); clean lab does not fetch. Lab servers bind loopback. | OK (lab-only code) |
| Plugins / modules | Modules run in-process; exceptions/timeouts isolated per module; plugins are not sandboxed; no plugin work this session. | Residual risk R2 |
| Browser egress | Route handler checks scope/budget but is not a network boundary; no pinning proxy; no per-identity browser contexts; Playwright unavailable and untested. | Residual risk R4 |

## 2. Residual security risks

- **R1 (Low/Medium) Local OAST listener:** any local process can post callbacks to loopback; attribution relies on the secrecy and freshness of the 165-bit token. An attacker who can read the token from the target's logs or from evidence could spoof a callback. Evidence is redacted only for known secret patterns, not for OAST tokens (the token URL is stored as evidence). Mitigation for remote use: none implemented (local-only deployment documented).
- **R2 (Medium) Plugin containment:** plugin code executes with scanner privileges. Operators must only install trusted plugins; no sandbox exists.
- **R3 (Low) Active timing payloads:** timing SQLi sends database sleep payloads (bounded to at most 2 candidates × 3 rounds per scan, configurable sleep, scan modes gated). On fragile production systems this can add load; operators should set `sqli_timing_candidates=0` if not permitted. No automatic CPU protection beyond the shared request budget/rate limits.
- **R4 (Medium) Browser egress:** browser traffic is not covered by IP pinning and route interception is bypassable by workers/WebSockets/popups; browser features are not enabled/verified in this environment. Do not rely on browser checks in production until an egress proxy and tests exist.
- **R5 (Low) Throttled probes:** resolved in code. Every 429/503 is counted per asynchronous task; a zero-finding run whose probes were throttled is stored as `inconclusive`/`INCONCLUSIVE`, and guarded checks record an inconclusive run instead of failing unmarked. Residual limit: a target that throttles for longer than the retry budget yields inconclusive, not a completed clean assessment.
- **R6 (Low) Lab-only smuggling probe:** `WEB-SMUG-001` requires LAB_ONLY and loopback; ensure profiles in production do not enable LAB_ONLY.

## 3. Checks that would strengthen confidence (not done)

- Static analysis (bandit/semgrep/ruff) and dependency vulnerability scan.
- Dedicated tests for secrets in OAST evidence and for emergency stop during OAST wait/identity login.
- Fuzz tests for insertion-point JSON/XML parsers and the redirect URL normaliser.
- Review of API authentication, report rendering and frontend code.

## 4. Conclusion

No new high-severity vulnerability was found in the reviewed changed code after the fixes listed in `APEX_BUG_TRACKER.md`. The review is limited to the reviewed scope; residual risks R1–R6 and the incomplete code audit prevent a claim that the whole tool is free of security defects.
