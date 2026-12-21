# APEX insertion-point engine

Module: `apex/web/insertions.py`. Tests: `tests/test_insertion_points.py` (27 tests).

## 1. Purpose

Turn discovered endpoints into normalised, single-parameter **insertion points** and build **request templates** that change one location while keeping the rest of the request structurally identical. The module performs no network access; it returns data, and the caller executes requests through `ScopedClient` so scope, budget and audit remain enforced.

## 2. Data model

`InsertionPoint` fields: `id`, `url`, `method`, `location`, `name`, `path`, `value`, `source`, `eligible`, `risk`, `notes`. `to_dict()` is used for scan state.

`RequestTemplate`: `url`, `method`, `content_type`, `body`, `headers`, `cookies`, `query` list, parsed `json_doc`, `json_path`, raw `xml_doc`.

## 3. Locations (10)

| Location | Source | Parsing |
|---|---|---|
| `query` | endpoint URL | query-string parameter pairs via `parse_qsl` |
| `form` | form endpoints (urlencoded) | field names parsed from body or endpoint parameters |
| `multipart` | multipart form endpoints | field names; file inputs annotated, not mutated |
| `json` | JSON request bodies | top-level keys |
| `json` (nested) | JSON request bodies | key paths up to depth 8 via `_json_key_paths` (e.g. `user.address.city`); array indices bounded to first 20 |
| `xml` | XML bodies | element text values; `_xml_set_element` applies edits |
| `xml_attr` | XML bodies | element attributes; `_xml_set_attribute` applies edits |
| `cookie` | endpoint cookies | cookie names; eligible only when explicitly present |
| `header` | endpoint headers | operator/discovered non-safety headers; eligible only when marked |
| `path` | endpoint URL path | numeric/UUID-like path segments |

`discover_points(endpoints, max_points=400)` deduplicates by endpoint/location/name and returns a list. `count_points(points)` returns a dict of counts per location. Each point gets a short random id (`q-...`, `j-...`, etc.).

## 4. Build templates

`build_template(endpoint, point, *, headers=None, cookies=None)` reconstructs the endpoint into a `RequestTemplate` and exposes the value at the requested point. `build_template` refuses ineligible points cleanly (returns a dict with an error/`None`) rather than silently mutating a protected field.

`mutation_candidates(value, limit=6)` returns a bounded set of replacement values for a source value (e.g. quotes/boolean pairs/angle-bracket markers/sleep-like tokens) for callers that want generic mutations. The SQLi engine has its own payloads.

## 5. Eligibility and safety rules

- Points are annotated `eligible=False` with a reason when the field should not be mutated automatically: obvious read-only/safety fields (e.g. `csrf`, `csrf_token`, `_token`, `authenticity_token`-like names), `submit`/`button`-type inputs, file inputs, numeric-only constraints where inapplicable, and non-HTTP header names (never `Host`, `Content-Length`, `Transfer-Encoding`, `Cookie` management headers).
- Values stored in insertion points are bounded in length (`value` truncation) to keep scan state small.
- URL schemes other than http/https are not produced (scope is enforced on execution anyway).
- `max_points=400` default prevents combinatorial blow-up; JSON depth 8 and array slice 20 bound nested points.
- Sensitive values (passwords/tokens) are not copied into `notes`; discovery only uses endpoint metadata provided by the crawler/modules.

Known limits: form field extraction for `form` depends on endpoint metadata; multipart file contents are never generated; XML edits are simple text replacements (namespace prefixes preserved as raw names, but no validating XML parser); GraphQL query documents are treated as JSON/form points only when the caller supplies structured input.

## 6. Integration

- `apex/scanner.py::m_crawl` calls `discover_points(ctx.shared["endpoints"])`, stores the dicts and the location summary in `ctx.shared` and persists them via `store.py`.
- `apex/web/sqli.py` uses `discover_points` and `build_template` to build error-, boolean- and timing-based probes; the lab fixtures `/item?q=`, `/product?q=`, `/delay?q=` are exercised by `tests/test_sqli.py`.
- Future consumers (XSS, SSRF, traversal headers/cookies) can reuse the same points; browser-originated forms are NOT part of this integration because browser exploration is not available.

## 7. Tests

`tests/test_insertion_points.py` covers every location, nested JSON paths, array bounds, XML element/attribute round trips, template reconstruction, eligibility rules (CSRF, submit, file, Host/Content-Length headers), mutation candidates, deduplication, count summary, max point cap and value truncation.
