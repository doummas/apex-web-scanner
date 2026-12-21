# APEX network security

This document describes the implemented network controls and their exact limits.

## 1. One destination decision: `apex/core/network_policy.py`

`NetworkPolicy(scope)` is used by `ScopedClient` for every HTTP request and redirect hop.

Order of checks for each URL:

1. Emergency stop and cancellation flags (`ScopedClient._guard`).
2. `Scope.check_url`: scheme must be http/https, host/port/path-pattern/method controls apply (`apex/core/scope.py`).
3. `NetworkPolicy.validate_destination`:
   - scheme, host and port are checked again through `Scope`;
   - literal IPs are checked against excluded CIDRs, then allowed CIDRs;
   - when the scope has any CIDR constraint (allowed or excluded) or CNAME checking is enabled:
     - the hostname is resolved once per request via a pluggable resolver (default `socket.getaddrinfo`, all IPv4/IPv6 answers);
     - every answer is validated: any address in an excluded CIDR, or (when `allow_cidrs` is set) any address outside the allowed CIDRs, refuses the whole hostname;
     - **mixed answers are refused**; APEX never silently picks the approved address from a mixed answer;
     - DNS resolution failure when IP constraints exist fails closed (`DestinationRefused`, a subclass of `OutOfScope`);
     - optional CNAME chain checking (`check_cname=True` plus a chain resolver; dnspython default) refuses chains that reach an excluded domain. Third-party CDN CNAME targets are not refused by name alone; their resolved addresses are validated by the steps above;
     - the first validated address is returned as a **pinned destination**: the request connects to that IP while the original `Host` header and TLS SNI hostname (`sni_hostname` request extension, supported by httpcore) are preserved. Certificate verification uses the hostname. This closes the DNS time-of-check/time-of-use gap for the request that was validated.
4. Request budget acquisition (`ResourceBudget.acquire`) and overload circuit check.
5. Rate limiting and concurrency semaphore, audit event, request sent.

Limits:

- When the scope is domain-only (no allowed/excluded CIDRs and CNAME checking off), no DNS resolution is performed at request time. Redirect destinations are still re-validated against scope at each hop.
- The resolver injectable (`resolver=`) makes policy tests deterministic.
- Pinning is implemented for the async HTTPX transport. Raw lab sockets (`WEB-SMUG-001`, WebSocket handshake check) do their own `scope.check_host`/socket work and are LAB_ONLY / handshake-only; they are not routed through `NetworkPolicy`.

## 2. Redirects

- `follow_redirects=False` at the HTTPX level; `ScopedClient._request_once` follows manually, re-validating every hop against scope, destination policy and budget. Redirects that leave scope are not followed (the 3xx response is returned for evidence).
- 301/302/303 after POST switch to GET **and drop the request body**; 307/308 keep the method and body. Regression tests: `tests/test_http_semantics.py`.
- Open-redirect detection (`check_open_redirect`) deliberately does not follow off-host destinations; it follows in-scope hops up to 5 and reports the final resolved external destination, treating backslashes as slashes (browser behaviour).

## 3. Request budget

`apex/core/budget.py` is shared by the HTTP client, identity sessions and browser route handler:

- `max_requests_per_target` must be >= 0; negative values raise `ValueError`; 0 blocks all requests.
- Every HTTP attempt (including retries and each redirect hop) acquires budget inside `_guard`.
- Audit snapshot records counts per host, blocked count, source and a bounded event log.
- Identity sessions in `api_authz` receive `ctx.budget` (the scan budget), not a new budget.

Not implemented: separate per-module/per-identity sub-budgets and a global deadline beyond the existing `max_duration_seconds` watchdog (which cancels the orchestrator).

## 4. Throttling and transient failures

- Transient transport errors (`httpx.TimeoutException`, `NetworkError`, `ProtocolError`) are retried only for GET/HEAD/OPTIONS: 3 retries, exponential backoff with jitter, interruptible by emergency stop/cancellation.
- 429/503 responses set `Resp.throttled=True` and parse `Retry-After` (delay-seconds or HTTP-date) into `Resp.retry_after`. Safe methods retry up to 3 times, waiting at most `max_throttle_wait` (30 s default). State-changing requests are never retried.
- Circuit breaker: after `throttle_threshold` (default 4) consecutive 429/503 responses for a host, further requests to that host raise `TargetThrottled` without sending. A successful (non-5xx) response resets the streak. The client calls `ScanContext.note_throttle` for every 429/503 and before it raises `TargetThrottled`; `ctx.shared["target_throttled"]` stays set for reporting.
- Every retry acquires budget.

Throttle-to-verdict propagation: throttle signals are counted per asynchronous task. When a test run marks `executed` or `not_applicable` with zero findings and its own probes met a 429/503, `ScanContext.mark` converts the run to `inconclusive` with `INCONCLUSIVE` outcome. Checks that let `TargetThrottled` propagate are called through `ScanContext.guarded`, which records an `inconclusive` run instead of leaving the test unmarked. A run that did produce findings keeps its outcome and is not demoted.

Limits: no structured WAF-interference classification in the client beyond the existing baseline `interference_label`. A long overload period is not retried indefinitely; the circuit opens after the threshold.

## 5. Browser egress

`apex/web/browser.py` installs a Playwright route handler that checks scope and acquires the shared budget for document and subresource requests, and records blocked requests. Playwright is not installed here and Chromium launch is not validated. Route interception alone is not a complete security boundary (workers, service workers, WebSockets, popups, iframes, downloads); a policy-enforcing proxy is NOT implemented. No browser coverage is claimed.

## 6. Protocol transports

- HTTP/1.1 over HTTPX is the only tested transport. HTTP/2 is not enabled or tested; HTTP/3 is not implemented.
- `WEB-SMUG-001` uses a raw loopback socket in LAB_ONLY mode only and never desynchronizes a shared connection.
- WebSocket check (`API-WS-001`) sends one handshake with a foreign Origin; gRPC and service checks use their existing adapters (optional dependencies installed for tests).

## 7. Tests

- `tests/test_network_policy.py`: literal/excluded IPs, pinning, IPv6 pinning, mixed answers, excluded CIDR for hostnames, DNS failure fail-closed, domain-only no-resolve, CNAME chain, loopback resolver, pinned request Host header and SNI extension, refused mixed answer sends no request.
- `tests/test_throttle_handling.py`: Retry-After parsing, GET retry/budget, 503 retry, 429 marking, POST no-retry, circuit breaker, streak reset, budget exhaustion during retry, context throttle observation, zero-finding executed run -> INCONCLUSIVE, findings not demoted, per-task isolation, guarded reflection/SSTI checks, clean probe stays NEGATIVE.
- `tests/test_http_semantics.py`: 302/303 POST -> GET without body, 307 preserves POST/body, HTTPS pinning sets SNI.
- `tests/test_dns_scope.py`, `tests/test_client_retries.py`, `tests/test_client_streaming.py`, `tests/test_budget_config.py` (existing).
