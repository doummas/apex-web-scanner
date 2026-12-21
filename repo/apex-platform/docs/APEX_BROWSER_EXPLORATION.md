# APEX browser exploration

Module: `apex/web/browser.py`; tests: none executable in this environment.

## 1. Current status: NOT VERIFIED / UNAVAILABLE

- `availability()` reports Playwright availability by attempting an import; in this environment Playwright and Chromium are not installed, so the scan marks the browser module `unavailable` and continues with HTTP-only discovery.
- No browser exploration result in this session is real. All live tests used HTTP servers (ThreadingHTTPServer / `apex.lab.apps`), not a browser.

## 2. What exists in code (read, not executed)

- `run(ctx)` launches Chromium headless via Playwright when available, attaches request routing:
  - each document/subresource request is checked against `ctx.scope.check_url` and acquires `ctx.budget`;
  - blocked requests are recorded with reasons in the returned summary;
  - navigation timeout and page count are bounded by options;
  - links discovered from the DOM (`_dom_links`) are normalised (resolved against the page URL, fragments removed, http/https only) and returned for merging into crawl results;
  - cookies/storage are not extracted into findings.
- Option gates: browser module runs only when enabled and available; it is never required for other modules.

## 3. Security gaps (why route interception is not enough)

- A Playwright route handler sees HTTP(S) requests made through the browser context, but workers/service workers, WebSockets, popups/new contexts, iframes, downloads, DNS prefetch, and speculative connections can bypass or race handler checks.
- There is no policy-enforcing egress proxy (e.g. CONNECT proxy validating destination IP with pinning) as described in the APEX 2.0 network boundary requirement; `Route.continue_` cannot pin the IP the browser resolves, so DNS rebinding remains possible for browser traffic.
- Browser contexts are not isolated per identity (no per-identity storage/cookie jars in code).

## 4. Required work before browser exploration can be claimed

1. Install Playwright and Chromium in the runtime environment (not done here; requires network download).
2. Add an egress proxy that repeats `NetworkPolicy` checks (resolve once, validate all answers, pin IP, enforce scope, budget, audit) for every browser connection.
3. Add per-identity browser contexts sharing the identity session's cookies or logging in inside the context.
4. Add integration tests: in-scope page renders, off-scope subresource blocked, redirect to off-scope blocked, CSP/console error capture, budget exhaustion stops navigation.
5. Validate against the lab SPA fixtures and record results.

Until those are done, XSS confirmation remains reflection-context based, and authenticated browser workflows are not tested.
