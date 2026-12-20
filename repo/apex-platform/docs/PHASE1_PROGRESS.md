# 0.13.0 progress (honest status)

Environment: no network, so pytest/fastapi/pydantic/sqlalchemy/typer/rich are NOT installed.
The pre-existing suite (246 test functions) was NOT run. Only stdlib-importable code was run.

| Item | Status | Verified how |
|---|---|---|
| `apex/scanascode/migrate.py` schema migration framework (chain, no downgrade, no mutation) | implemented | 4 unittest cases, run |
| `apex config migrate` CLI | implemented | compiles only; not executed (needs typer) |
| `apex/rules/dsl.py` rule DSL: HTTP + source conditions, fixtures required, ReDoS/size/depth guards, policy gate | implemented | 12 unittest cases, run |
| `apex rule lint` / `apex rule test` CLI | implemented | compiles only; not executed |

Not started: everything else in the 0.13.0 directive (planner control, browser crawl integration, dashboard
upload/rule UI, AST rule conditions, rule packs with integrity checks, distributed workers, etc.).
No registered v1->v2 migration exists because no breaking schema change has been made; additive fields stay in v1.
The rule DSL is not yet wired into the scan engine or dashboard, so it is not yet usable in a scan.

## Discovery engine (second directive) - core only

| Item | Status | Verified how |
|---|---|---|
| `apex/discovery/inventory.py`: resource records, classification (extension/MIME, no body reads), sensitive-name metadata-only policy, dedupe via existing `urlutil.canonicalize`, 9 discovery states, coverage (never `complete: true`), cap reporting, snapshot diff | implemented (pure library) | 8 unittest cases, run |
| `apex/discovery/tree.py`: directory hierarchy with provenance; path-hierarchy/navigation/reference edges kept separate; `is_real_directory` only with listing/sitemap/source evidence; directory-listing parser (names + listed metadata, traversal-safe) | implemented (pure library) | 5 unittest cases, run |
| `apex/discovery/pathdisc.py`: hostile-dictionary validation, bounded dry-run-capable planner with scope callback, lab-only broad lists, outcome classification incl. soft-404 baseline | implemented (pure library) | 8 unittest cases, run |

NOT done: none of this is wired into the crawler, scan orchestrator, browser adapter, scope-enforced HTTP client,
database (no migration/snapshot persistence), API, scan-as-code settings, dashboard views, exports (GraphML/Mermaid/CSV),
reports, source-repository tree, JS/CSS/JSON resource analysis, large synthetic lab sites or benchmarks.
These modules are therefore NOT yet usable in a scan and must not be listed as functional in the Module Control Centre.
Full existing suite not run (dependencies unavailable offline).

## Third directive (identity + plugin framework) - Phase 0 done, Phase 1 library slice

| Item | Status | Verified how |
|---|---|---|
| `docs/PHASE0_INVENTORY.md` | done | claims checked against code |
| `migrations/0009_identity_plugins.sql` | implemented | applied on SQLite with all earlier migrations, FK check clean |
| `apex/security/`: scrypt passwords, sessions + CSRF, hashed API tokens (one-time secret, expiry, revoke, rotate, no scope escalation), login lockout, 5-role RBAC, append-only audit with redaction, tenant/project-scoped reads | implemented (DB-API/SQLite) | 44 unittest cases incl. cross-tenant IDOR both ways, customer-viewer project limits; 3 mutation checks confirmed tests fail when isolation/revocation/state-capping is removed |
| `apex/plugins/`: strict manifests, lifecycle (quarantine, enable by admin only, upgrade resets to disabled, rollback, uninstall), capability facade, timeout/failure isolation, emergency-stop and mode-ceiling gating, source lint, one first-party passive plugin | implemented (library) | same suite |

Total tests run this session: 79 (stdlib unittest). The original 246-test suite has still NOT been run (dependencies unavailable offline).

NOT done: FastAPI auth dependencies and routes (the API still uses the shared bearer token), cookie sessions in the dashboard, plugin CLI/API/dashboard view,
persistence adapter for plugin_state/plugin_runs, wiring plugins into the orchestrator and central FindingStore/verify(), MFA, PostgreSQL tests, queue/worker,
browser containment tests, and every P0/P1/P2 module except the single headers plugin.
