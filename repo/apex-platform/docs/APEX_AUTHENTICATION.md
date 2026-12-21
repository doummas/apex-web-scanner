# APEX authentication and identity isolation

Module: `apex/web/identity.py` (`IdentityConfig`, `IdentitySession`, `IdentityManager`, `extract_login_form`, `find_csrf_field`, `has_password_form`).

## 1. Isolation model

- `IdentityManager.create(name, headers=)` creates one `IdentitySession` per identity.
- Each session owns its own `ScopedClient`, therefore its own HTTPX connection pool and cookie jar. Cookies never cross sessions.
- Sessions receive the **scan's shared `ResourceBudget`** when created by a scan (`api_authz._ensure_sessions` passes `ctx.budget`), so identity traffic is accounted for in the same per-target budget as every other request.
- Each session keeps bounded request history (default 200 entries) with metadata only: time, identity, method, origin, path (no query string), status, session state. No headers, cookies, bodies or credentials are stored.
- Session `repr` shows only name and authentication state.

## 2. Login workflow

`IdentityConfig.from_options(name, entry)` reads an operator-supplied identity entry:

```json
{
  "identities": {
    "alice": {
      "role": "user",
      "login": {
        "url": "https://app.example/login",
        "username": "alice", "password": "...",
        "username_field": "username", "password_field": "password",
        "csrf_field": "csrf_token",
        "auth_check_url": "https://app.example/account",
        "expect_text": "Signed in as alice",
        "logout_marker": "Logout",
        "success_url_contains": "/dashboard",
        "extra_fields": {"remember": "1"}
      }
    }
  }
}
```

Credentials are passed separately to `IdentitySession.login(cfg, username, password)`; `IdentityConfig` never stores them. Passwords are kept only in the live session (`_password`, `_secrets`) and cleared on `close()`. Scan persistence excludes `identities` from stored options (existing behaviour, re-verified by test).

`login()` steps:

1. `GET login_url` with redirects followed in scope.
2. Parse the form that contains a password input (`extract_login_form`): action URL resolved against the page URL, all hidden inputs collected.
3. CSRF field: configured `csrf_field`, or the first hidden field whose name matches `csrf|xsrf|authenticity|nonce|token`. The hidden token value is sent in the form; the cookie jar carries the matching cookie.
4. `POST` form-encoded username/password + hidden fields + extra fields, following redirects (301/302/303 become GET without body).
5. `_verify()`.

## 3. Authentication verification (not HTTP 200)

`_verify()` collects positive signals and problems:

- Positive: `expect_text` present on the auth-check response; `logout_marker` present (case-insensitive); `success_url_contains` matched on login or auth-check URL.
- Problems: login POST returned 401/403; body contains failure markers ("invalid credentials", "login failed", etc.); still on the login path after POST; password form present on auth check; auth check ended on a login path (unless `expect_text` configured); `expect_text` configured but absent; auth check 401/403; throttle/transport failure on auth check.

Decision:

- Any problem -> not authenticated, `last_auth_error` recorded.
- Positive signal -> authenticated.
- Configured `expect_text`/`success_url_contains` but no positive signal -> not authenticated.
- No marker configured: authenticated only if the POST left the login form without failure indicators and the auth check did not show a login form; reason string states this weaker basis explicitly.

## 4. Session expiry and reauthentication

- `IdentitySession.request()` checks `_expired_response`: 401; 3xx redirect to a login-like path; login form on a login-like URL; or a page with a password form that lacks the configured `expect_text` while authenticated.
- On expiry: `expired=True`, `expiry_count += 1`, `authenticated=False`.
- Reauthentication is automatic **only** for safe methods (GET/HEAD/OPTIONS) and only when login credentials are held. The original safe request is replayed once after a successful re-login; `reauth_count` increments.
- State-changing requests (POST/PUT/PATCH/DELETE) are never replayed automatically after expiry.
- `expired` is cleared when a login attempt starts; `expiry_count` preserves the history.

## 5. Integration with authorization checks

`apex/web/api_authz.py`:

- `_ensure_sessions(ctx)` lazily creates a manager and logs in every identity that has a `login` entry. Failed logins are recorded in `ctx.shared["identity_errors"]`.
- `_as(ctx, ident, url)` uses the identity's session when one exists (isolated cookies); otherwise falls back to the existing static header path (unchanged for existing tests).
- `check_bola` marks `API-BOLA-001` as `inconclusive` when no finding is produced and an identity login failed, instead of reporting a clean executed test.
- `run()` closes and removes the manager at the end of the module.
- `check_bfla` / `check_data` continue to use `_as` and therefore benefit from sessions for login-based identities.

Lab support (`apex/lab/apps.py`, kinds `vuln` and `clean`): `/login` GET returns a form with hidden `csrf_token` and sets a `csrf` cookie; POST validates credentials (`alice/pw-alice`, `bob/pw-bob`) and CSRF, then 302 to `/account` with `Set-Cookie: sessionid=user-<name>; HttpOnly; SameSite=Lax`; `/account` shows "Signed in as <name>" with a Logout link or redirects to `/login`; `/whoami` returns the session user; API order/admin/me endpoints also accept the session cookie.

## 6. Not implemented / limitations

- Operator-assisted MFA and CAPTCHA flows are not supported.
- Only one password form per login page and hidden-input CSRF tokens (no meta-tag-only header CSRF, no JavaScript-computed tokens).
- No login rate-limit/backoff logic for credential submissions beyond the shared request budget; APEX does not guess credentials or enumerate accounts.
- Login history is in memory only; no durable identity-specific crawl histories across scans.
- Browser contexts per identity (Playwright) are not implemented/validated.

## 7. Tests

`tests/test_identity_isolation.py` (10 tests): form/CSRF extraction, two identities isolated cookies and states with shared budget, wrong password on HTTP 200 is not authenticated, configured positive marker required, history never stores secrets/bodies and scrub works before close, expiry detected + safe-method reauth only (POST not replayed), scope enforcement, authenticated BOLA scan on vulnerable lab (CONFIRMED, secrets absent from persisted config/findings/state), clean lab BOLA quiet, failed login -> `inconclusive`/`INCONCLUSIVE` instead of negative. Existing `tests/test_api_services.py` (33 tests) still passes with static-header identities.
