# APEX OAST architecture

Package: `apex/oast/` (`models.py`, `event_store.py`, `callback_server.py`, `correlation.py`, `provider.py`, `__init__.py`).

## 1. What is implemented

### Unique correlation identifiers

- `OASTEventStore.allocate(scan_id, test_id=, endpoint=, insertion_point=, technique=, ttl=)` creates a token from lowercase letters and digits, 32 characters (about 165 bits).
  - Lowercase + digits only because DNS names are case-insensitive; a mixed-case token did not survive a DNS callback (found by `tests/test_oast.py::test_local_dns_callback_server_receives_query` during development and fixed).
- Each allocation stores the scan, test, endpoint, insertion point, technique, creation and expiry timestamps, plus optional `dns_name` and `http_url`.
- Allocations are bounded (`max_allocations`, default 5000); capacity exhaustion raises `AllocationCapacityError`.

### Local callback service (`LocalCallbackServer`)

- Binds only to loopback (`127.0.0.1`/`::1`); non-loopback bind raises `ValueError`.
- HTTP: `ThreadingHTTPServer`, any method. Path `/<token>/...` records an `Interaction(kind="http")` with method, path, query, remote address and capped user-agent. Unknown tokens are recorded as **unattributed**. Responds `ok`; never logs requests.
- DNS: UDP socket on loopback using dnspython to parse queries and build responses. `<token>.<dns_domain>` A queries are recorded as `Interaction(kind="dns", method="A", path=qname)` and answered `127.0.0.1`; other domains get NXDOMAIN. If dnspython is unavailable the DNS listener is skipped (HTTP only).
- `availability()` explicitly reports `deployment: "local-only"`, `public_dns_supported: False`, with a note that public DNS OAST needs delegated DNS records and reachable infrastructure. No public provider is claimed or implemented.

### Event store (`OASTEventStore`)

- Exact duplicate callbacks (`token, kind, remote, method, path, query`) increment `count` and update `last_seen`; they do not create new records.
- Events for unknown tokens or after allocation expiry are marked `attributed=False` and counted in `unattributed_callbacks`; they are never returned by `events_for(token)`.
- `ttl` (default 300 s) bounds correlation time; `retention` (default 600 s) bounds event storage; `expire()` removes expired allocations and stale events; the store is bounded by `max_events`.
- Thread-safe (lock around allocations and events) because the callback server runs in background threads.

### Correlation (`correlate`, `wait_for_interaction`)

- Unknown token or expired allocation: `NOT_TESTED` or `INCONCLUSIVE`.
- HTTP callback with exact token: `CONFIRMED`, reason "application-originated HTTP callback correlated by unique token".
- DNS callback with exact token (no HTTP): `CONFIRMED`, explicitly labelled "DNS interaction only".
- No callback: `INCONCLUSIVE`, reason states that absence of a callback is not proof that the issue is absent. **Never `NEGATIVE`.**
- DNS and HTTP events are returned in separate lists with `interaction_kinds`.
- `wait_for_interaction(provider, token, timeout=)` polls until confirmed or timeout (used for delayed callbacks).

### Provider (`LocalOASTProvider`)

- Wraps store + local server; `allocate()` fills `http_url = http://127.0.0.1:<port>/<token>` and `dns_name = <token>.oast.apex.test`.
- `correlate`, async `wait`, `expire`, `availability`, `stop`. Context-manager support.

## 2. Integration with scans

- `scanner.run_scan`: when `options["oast"]` is truthy (`{"mode": "local", "ttl": ..., "retention": ...}` or `True`), a `LocalOASTProvider` is created, attached to `ScanContext.oast`, its availability is stored in `ctx.shared["oast_availability"]`, and it is stopped in the final `finally`. If `options["oast"]` is absent, no callback server is started.
- `apex/web/active.py::check_ssrf`:
  - Existing passive parameter-name heuristic still reports `WEB-SSRF-001` (POTENTIAL, LOW).
  - New `_ssrf_oast` (rule `WEB-SSRF-002`, policy CORR: two independent evidence items) allocates a unique token per candidate, sends the token URL in the parameter, waits up to `options.oast_wait_seconds` (default 2 s), and reports CONFIRMED only when the exact token callback is recorded. Evidence: the probe HTTP exchange and the correlated callback (distinct independent keys).
  - If no callback is observed the run is marked `inconclusive` (never negative). If no OAST provider is configured the test is marked `blocked`.
  - Only URL-like parameters from discovered GET endpoints are tested (up to 10). The lab `/fetch` fixture performs a loopback HTTP fetch only for `http://127.0.0.1`/`localhost` URLs to exercise the callback locally; clean lab does not fetch.
- `WEB-SSRF-002` is registered in `apex/catalogue_ext.py` with explicit limitations (local provider proves loopback callbacks only).

## 3. Not implemented

- Public DNS OAST / remote provider with DNS delegation.
- Out-of-band XXE and blind SQLi workflows (not integrated; see `docs/APEX_DETECTION_METHODS.md`).
- External provider adapter interface (only the local provider exists; no placeholder class is created).
- Persistent OAST event storage in the database (events live in memory for the scan lifetime). Scan output records availability only, not individual callback events beyond finding evidence.
- Callback protection against misuse beyond loopback binding, random 165-bit tokens, bounded storage and no sensitive logging. Any local process can still reach the loopback listener.

## 4. Tests

`tests/test_oast.py` (12 tests): unique tokens and context, exact-token correlation and unattributed callbacks, DNS vs HTTP separation, duplicate dedupe, no-callback is INCONCLUSIVE, delayed callbacks within TTL and after expiry, expiry/retention cleanup, positive TTL and capacity bounds, live local HTTP callback server, live local DNS query via dnspython, `wait_for_interaction` timeout, non-loopback bind refusal.

`tests/test_oast_integration.py` (3 tests): scan with local OAST on vulnerable lab -> `WEB-SSRF-002` CONFIRMED with `http_exchange` + `oast` evidence; clean lab -> no finding, run `inconclusive`/`INCONCLUSIVE`; scan without OAST -> `blocked`/`BLOCKED`.
