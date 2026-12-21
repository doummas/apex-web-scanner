# APEX application intelligence

Module: `apex/appmap.py`, plus `apex/web/insertions.py` summary and `apex/planning.py`.

## 1. Application map (`apex/appmap.py::build`)

`build(ctx)` constructs a JSON-serialisable inventory from crawl results and shared context:

- pages (normalised URLs, status, content type, title, links, depth, origin, evidence and timestamps),
- resources (scripts, stylesheets, images, documents, with discovery source),
- forms (action, method, fields, CSRF-like hidden fields, source page),
- endpoints (URL, method, parameters, source such as link/form/script/API document; deduplicated),
- technologies (observations with provenance),
- API documents (OpenAPI/Swagger/GraphQL documents found),
- controls and hypotheses (candidate vulnerabilities inferred from inputs, cookies, auth, etc.),
- RTIG (request/technology interaction graph: nodes and edges linking pages, forms, endpoints, resources, controls, hypotheses, findings with evidence references),
- authorization observations (identities, roles, resources, observations),
- assumptions (explicit unknowns such as unverified authentication, missing responses).

Stored in `ctx.shared["application_map"]` and persisted in scan state (`store.py` light keys).

## 2. Insertion-point summary

After `crawl`, `scanner.m_crawl` runs `insertions.discover_points(endpoints)` and stores:

- `ctx.shared["insertion_points"]`: list of insertion-point dicts (`id`, `url`, `method`, `location`, `name`, `path`, `value` (bounded), `source`, `eligible`, `risk`, `notes`),
- `ctx.shared["insertion_points_summary"]`: counts per location plus `total`.

`m_appmap` adds `application_map["insertion_points_summary"]`. These fields let the map answer "what inputs does this endpoint accept, and where are they inserted?" without re-parsing raw endpoint entries.

## 3. Querying

There is no dedicated query API this session; consumers read the inventory JSON via the scan API/store (`application_map` in shared state) and the CLI `--format json` output. `tests/test_appmap.py`, `tests/test_appmap_intelligence.py`, and `tests/test_rtig.py` (existing) cover graph integrity, provenance, assumptions and evidence references. The insertion-point summary keys are verified in the crawl/appmap tests.

## 4. Planning

`apex/planning.py::build(ctx, app)` combines the catalogue, live observed types (`_live_types`) and cost estimates into a plan; `enforcement_decision(ctx, test_id)` gates dispatch once the map exists. Unknown/unsupported test requirements are recorded, not assumed. Per-category scheduler explanations and dynamic re-planning are NOT implemented.

## 5. Limitations

- The map reflects what the crawler and modules observed; JavaScript execution is not performed, so client-rendered routes can be missing.
- Proxied tools' output (if any) is only represented through existing importers; no new importer was added this session.
- RTIG relationships are derived from observed links/forms/scripts and heuristic hypotheses; hypotheses are explicitly labelled with confidence and are not findings.
- No external graph database; the map is a JSON structure bounded by crawl caps.
