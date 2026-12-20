# Phase 0 - architecture inventory and gap matrix (APEX 0.13.0 WIP)

Every row below was checked against code in this repository, not against documentation.
Classification: EXISTING / PARTIAL / MISSING / NEW (added in this session, see Phase 1 status).

## Verified facts about the repository
| Claim in the spec | Verified result | Evidence |
|---|---|---|
| Single optional bearer token, no user RBAC | TRUE | `apex/api/app.py` ~L83-87 compares `Authorization` to `APEX_API_TOKEN`; no user lookup |
| `users`, `integrations`, `intel_cache` tables exist but are unused | TRUE for all three | `migrations/0001_initial.sql`; no `FROM/INTO/UPDATE/JOIN` on them in `apex/**/*.py` (only lab fixtures mention `users`) |
| No tenant model | TRUE (before 0009) | no `tenants` table; `projects` had no owner column |
| Scans are asyncio tasks in the API process | TRUE | `app.py` L134 and L329 `asyncio.create_task(run_scan(...))`; no queue or worker |
| SQLite tested, PostgreSQL untested | TRUE | `db.py` has a `postgresql` dialect branch; no PostgreSQL test exists |
| Dashboard is vanilla JS and keeps a token in browser storage | TRUE | `api/static/app.js` L7 reads `localStorage.apex_token` |
| Browser adapter reports unavailable unless a real launch succeeds | PARTIAL | `web/browser.py` `availability()` returns `available: True, validated: False` when Playwright imports; `validated` becomes true only after a launch inside `run()` |
| Rule DSL exists in `apex/rules/dsl.py` | TRUE (added earlier this session) | not wired to the engine or UI yet |
| Existing `ModuleInfo` metadata | EXISTING | `apex/scanascode/modules.py`; plugin manifests are NOT yet bridged to it |
| CI / Docker smoke tests | MISSING | no `.github/`; Docker build not run |
| Scope modes | EXISTING | `Mode` IntEnum PASSIVE=1 .. LAB_ONLY=5 in `core/scope.py`; plugin mode list is checked against it by a test |

## Gap matrix for the requested roadmap
| Area | State | Notes |
|---|---|---|
| Users, passwords, sessions, API tokens, RBAC, tenant/project isolation, audit | NEW (library + migration, SQLite-tested) | not yet wired into FastAPI routes; existing routes remain on the shared token |
| Plugin manifest, registry lifecycle, capability facade, execution accounting | NEW (library) | not yet in CLI/API/dashboard; no persistence adapter to `plugin_state`/`plugin_runs` yet |
| First-party P0 module: headers/cookies review | NEW (one plugin) | consumes already-observed responses only; not yet fed by the real orchestrator |
| Decoder toolkit, traffic workbench, JS/API intel, passive posture suite | MISSING (one posture plugin only) | |
| Browser scope containment tests, Chromium launch validation | MISSING | Playwright is installed here but no browser binary was tested |
| OIDC/SAML/JWT, auth matrix, GraphQL, WebSocket, safe-active pack, cloud, crypto/privacy | MISSING | |
| Rule builder UI, integrations, queue/workers, scheduling, finding lifecycle | MISSING (rule DSL core only) | |
| PostgreSQL integration, Docker smoke, CI | MISSING / BLOCKED | no network or database service in this sandbox |

## Plugin API (as implemented)
`apex/plugins/manifest.py` (strict manifest + option schema), `apex/plugins/runtime.py` (`PluginRegistry`, `Facade`, `lint_source`).
A plugin receives only a `Facade`. Network access exists only if the host injects a scope/budget-enforced callable; the facade checks
the emergency stop before every call; plugins may propose findings only as POTENTIAL / INFORMATIONAL / RESEARCH_CANDIDATE.
Executable third-party plugins are recorded as quarantined and are never run (isolated worker runtime not implemented).

## Migration plan
`0009_identity_plugins.sql` is additive: tenants, memberships, user_credentials, api_tokens, sessions, security_events, plugin_state,
plugin_runs, plus `projects.tenant_id` (nullable). Legacy projects stay untenanted and are invisible to every tenant until an administrator
assigns them. Rollback: restore from backup (SQLite `.backup`), or drop the new tables and recreate `projects` without the column.
`security_events` is append-only by convention (no update/delete API); DB-level enforcement is not implemented.

## Dependency and licence review
No new third-party dependency was added. Password hashing uses stdlib `hashlib.scrypt`. Argon2id (`argon2-cffi`, MIT) is the planned
preferred option but is not installed here, so it was not used or tested. The Awesome Burp Extensions list was used only as a catalogue of ideas;
no code or payloads from it were copied.

## Versioning inconsistency to resolve
`pyproject.toml` and `apex/__init__.py` still say 0.12.0 while the plugin framework targets 0.14.0 (`APEX_VERSION` in `plugins/manifest.py`).
The built-in plugin is therefore reported `incompatible` against a 0.13.0/0.12.0 host. Bump all version sources together at release.
