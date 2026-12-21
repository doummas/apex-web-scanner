# APEX authorization intelligence

Modules: `apex/web/api_authz.py`, `apex/web/identity.py`, catalogue rules `API-BOLA-001`, `API-BFLA-001`, `API-DATA-001`; tests `tests/test_api_services.py` (33 tests), `tests/test_identity_isolation.py` (10 tests).

## 1. Implemented behaviour

### Identity model

- Identities are operator-declared under `options["identities"]` with static headers and/or a `login` workflow (see `docs/APEX_AUTHENTICATION.md`).
- Every login-configured identity gets its own `IdentitySession`: separate `ScopedClient`, connection pool and cookie jar; shared scan `ResourceBudget`; metadata-only history; secrets scrubbed at close.
- Identities without a `login` block continue to use the existing static header path unchanged.

### BOLA (broken object-level authorization)

- Candidate resources are endpoints with object identifiers from discovered API endpoints (explicit pattern in `api_authz.py`); ownership rules (which identity owns which resource path) come from operator options.
- `check_bola` sends the seed request as identity A, then requests the same resource as identity B through `_as(ctx, ident, url)`, comparing status, content type, body similarity and sensitive-field overlap against the identity-B baseline. A finding requires that B receives a materially equivalent successful resource body that A owns and that B's own baseline for that path is not the same content (existing logic, unchanged except session transport).
- Non-GET method mutation (e.g. changing another user's object) is gated by the scan's active-write permission; read-only variant only otherwise.
- If an identity login fails during session creation, `API-BOLA-001` is marked `inconclusive` when no finding results (rather than a clean executed negative) and `identity_errors` is stored in shared state. Detail explains that login failed for the named identity.

### BFLA (broken function-level authorization)

- Admin/internal function endpoints are requested as a low-privilege identity and compared with the privileged identity's successful response (existing logic). With login sessions, cookies follow the correct identity automatically.

### Sensitive data in API responses (`API-DATA-001`)

- Unchanged pattern-based sensitive-field detection with redacted evidence; requests use `_as` and therefore identity sessions.

### Authenticated lab verification

The lab `/login` + `/account` + `/api/v1/*` session-cookie authentication enables real login-based scans. `tests/test_identity_isolation.py::test_authenticated_bola_scan_on_vulnerable_lab_confirms...` runs a scan with `alice` (login) and `bob` (static or login) on the vulnerable lab: `API-BOLA-001` is CONFIRMED with evidence from two identities, and the password is absent from persisted scan state, findings and report output.

## 2. Limits and not implemented

- Identity/role/resource **auto-discovery** from responses (inferring ownership by comparing many accounts) is NOT implemented; ownership seeds must come from operator configuration.
- No automatic privilege-escalation chain search or attack-path engine.
- No state-restoring rollback engine for write-based authorization probes: write probes are only attempted when write testing is authorised and the existing rollback/limit guards apply; otherwise probes are read-only and that limitation is recorded.
- Login failures due to CAPTCHA/MFA are not solved (not supported); affected identities are reported as unavailable.
- No per-identity crawl: discovery is performed once as the primary session; identity-specific pages reachable only by another role may be missed.

## 3. Evidence and safety

- Authorization findings require independent evidence items from distinct identity observations (CORR policy route); they are not raised on HTTP 200 alone or status-only differences.
- All identity requests go through each session's `ScopedClient`, so scope, DNS/IP policy, throttling, retries and budget apply to every identity request.
- Request history and evidence never include cookies, tokens or passwords (scrub on close; redaction in findings).
