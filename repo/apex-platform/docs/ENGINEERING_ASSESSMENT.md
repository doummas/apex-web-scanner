# Initial engineering assessment (APEX TITAN, section 2)

Scope: the actual source tree at `repo/apex-platform/`, checked against code, not against documentation.

## Existing capabilities (verified)

- 143 registry tests, all marked implemented; coverage is computed per scan and never reports `complete: true` for observation-only coverage.
- Core safety: scope allowlist, five modes, rate/concurrency limits, per-target budget, emergency stop, audit log.
- Modules: dns, http, tls, ports, crawl, web_checks, js, api, wordpress, source, research, appmap, discovery (inventory, tree, pathdisc), intel, plugins/identity (DB-API layer), VPI (schema, 70 rules, engines, connectors, pipeline, UI), reporting, scan-as-code.
- Research engine: semantic taint, WordPress, fuzzing adapters (optional frameworks), property/invariant/differential tests, disclosure gates.
- VPI (added in the previous session): migration 0010_vpi.sql, `apex/vpi/` package, 70 versioned rules at 1.0.0, local fixture, UI tab, seven VPI_*.md docs.

## Partially implemented

- Browser engine: `apex/web/browser.py` exists but Playwright is not installed in this environment; availability reports importable/unvalidated until a Chromium launch is proven.
- Authorization: BOLA, BFLA and sensitive-data checks exist in `apex/web/api_authz.py` with operator-supplied identities. The identity/plugin framework (migration 0009, `apex/security/`) is DB-API only and is not wired into the FastAPI routes, which still use the shared bearer token.
- Differential: `apex/core/baseline.py` capture/comparison primitives exist; differential tests run only operator-declared properties.
- GraphQL: no dedicated engine; only incidental mentions in web/js.py, web/api.py, lab apps.
- Rule DSL: `apex/rules/dsl.py` exists but is not wired into the scan engine or dashboard.
- Version mismatch: `APEX_VERSION` in `apex/plugins/manifest.py` is 0.14.0; `pyproject.toml` and `apex/__init__.py` say 0.12.0.

## Missing (per the spec)

- Playwright install, Chromium launch validation, DOM XSS and browser interaction tests.
- Workflow/business-logic state machine engine.
- Attack-path / vulnerability chain engine.
- Adaptive testing planner.
- Real benchmark targets (Juice Shop, crAPI, WebGoat) and a benchmark matrix.
- CI (`.github/` is absent); PostgreSQL tests.
- FastAPI auth wiring to the identity framework.
- `.venv/` was not ignored (added to `.gitignore`).

## Files and components that need modification

- `apex/api/app.py` for identity wiring.
- `apex/core/orchestrator.py` and `apex/catalogue.py` for module registration.
- `apex/web/browser.py` for Playwright validation.
- `apex/web/api.py` for GraphQL analysis.
- `apex/core/baseline.py` for the protocol/differential engine.
- New modules: workflow engine, attack-path engine, adaptive planner.
- Version files: `pyproject.toml`, `apex/__init__.py`, `apex/plugins/manifest.py`.

## Test status (observed)

Full suite with the project `.venv`: 472 passed, 2 failed, 30 errors, 10 skipped.
The 2 failures and 30 errors come from missing optional dependencies (reportlab, grpc, python-docx, redis, pymongo, elasticsearch), not from code regressions.
