# APEX security model

This document describes the scanner's own security controls, the threats it defends against, and controls that are still missing.

## 1. Authorisation and scope

- Scope object (`apex/core/scope.py`) defines schemes, hosts/domains, ports, path allow/deny patterns, methods and CIDR allow/exclude; target URLs are validated at start and every request.
- The API/CLI require an explicit authorisation confirmation for scans (`authorized_by`, `confirmed` semantics covered by existing tests); lab loopback targets are allowed by a lab-only scope used in tests.
- Per-request `_guard` checks emergency stop/cancellation, scope, destination policy, budget, rate limit and host circuit state before any socket work.
- Redirects are followed manually with scope re-check per hop; off-scope redirects are not requested. For open-redirect analysis the external destination is reported but never contacted.

## 2. Network boundary

- `NetworkPolicy` resolves hostnames once per request when IP constraints/CNAME checks apply, validates every resolved address, refuses mixed answers, fails closed on DNS errors, and pins the validated IP while sending the original Host header and TLS SNI. This prevents DNS-rebinding TOCTOU for the HTTPX transport.
- Raw-socket probes exist only in LAB_ONLY mode against loopback and never desynchronise shared connections; WebSocket handshake check sends one scoped handshake.
- Browser traffic is NOT covered by the pinning policy and route interception is not a complete egress boundary (see `APEX_BROWSER_EXPLORATION.md`). No browser scan is claimed.

## 3. Budget, load and availability

- Shared `ResourceBudget` caps requests per target; every attempt (including retries, redirect hops and identity login/replay requests) consumes budget.
- Rate limiting and concurrency limits exist (existing). 429/503 responses are honoured: `Retry-After` parsing, bounded safe-method retries, per-host circuit breaker, state-changing requests never retried, throttled probes recorded.
- Timing SQLi probes are bounded (max 2 timing candidates, 3 rounds, configurable sleep default 2 s, payload delay capped by option validation `<=10s`) and only run in safe-active mode when explicitly enabled by the profile. Lab fixtures cap emulated sleep at 1 s.
- Maximum scan duration watchdog cancels modules (existing).

## 4. Secrets and privacy

- Stored scan config excludes `identities` (verified by test); OAST availability only is stored, not tokens/callbacks.
- Identity session history keeps metadata only (no query strings, headers, cookies, bodies, passwords); `scrub()` removes secrets; passwords are cleared on `close()`. `IdentityConfig` never holds passwords.
- Evidence values are redacted via `findings.redact`; BOLA/XSS/SSRF/CORS findings avoid echoing cookies/tokens; authorization finding evidence uses redacted excerpts.
- OAST tokens are random 32-char lowercase alphanumeric; callbacks are recorded without request bodies and capped; callback server binds loopback only and never logs payloads.
- Logs: client/audit records method/URL/status only; exceptions are classified without secret values. Reports are data files produced by the operator.

## 5. Plugin and module containment

- The module orchestrator runs modules in-process with timeouts and exception isolation; a failing module yields an error/blocked test result rather than crashing the scan (existing behaviour, tested for failures/timeouts).
- Plugins (`apex/plugins`) are Python-level conventions, NOT a security sandbox: a malicious plugin has the scanner's privileges. No plugin example/containment work was done this session; operators must only load trusted plugin code.
- No arbitrary code execution, shell execution or expression evaluation is performed on scan data by the core; template/report generation treats findings as data.

## 6. Lab-only and experimental features

- Lab fixture servers bind loopback only and are selected by lab options in tests. They do not require target interaction.
- `WEB-SMUG-001` requires LAB_ONLY mode and targets loopback; it is excluded from normal profiles.
- OAST local provider is explicit in availability output (`deployment: local-only`, `public_dns_supported: false`).

## 7. Residual risks and missing controls

1. Browser egress is unenforced/unverified (no proxy, no pinning, no per-identity contexts).
2. Local OAST listener is reachable by any local process; callbacks are unauthenticated by design (possession of 165-bit token is the secret). Token leakage in logs/evidence would allow spoofed callbacks; evidence stores token URLs only inside redacted finding evidence.
3. Throttling outcome is not propagated into every detector's verdict; a throttled request can leave an executed zero-finding run unless the check explicitly handles `TargetThrottled`.
4. Plugins are unisolated.
5. PostgreSQL was not tested; SQLite connection settings were not security-hardened beyond existing code.
6. Multi-tenant API isolation relies on the existing auth layer; it was not re-audited in depth this session.
7. Scan API exposes stored scans/reports; existing access checks were not re-audited line by line.
8. Supply chain: dependencies installed from lock/requirements in `.venv`; no SBOM/vulnerability scan was performed.

## 8. Verification

Security-relevant tests added this session: `tests/test_network_policy.py`, `tests/test_throttle_handling.py`, `tests/test_http_semantics.py`, `tests/test_oast.py` (loopback bind refusal, unattributed callbacks), `tests/test_identity_isolation.py` (cookie isolation, no secrets in history/state, safe-method reauth), `tests/test_outcomes.py`. Existing scope/budget/redaction tests continue to pass.
