# VPI Implementation Report

## 1. Summary

Vulnerability Pattern Intelligence is implemented as an integrated APEX
subsystem. It ingests public sources, normalizes records, correlates root
causes, proposes versioned rules, validates them, requires human approval, and
runs active rules in the normal scan lifecycle. Findings use the existing APEX
finding and evidence path. All VPI rows are tenant-scoped.

No AI model is used at scan time. Detection rules are deterministic and offline.
No private HackerOne data, authentication bypass, uncontrolled DoS test, real
financial operation or internal/metadata target is used. Test data is local and
synthetic.

## 2. Delivered parts

| Requirement | Delivery |
|---|---|
| At least three public sources | NVD, CISA KEV, OSV, GitHub advisories, CERT/CC, HackerOne public API, research/vendor feeds and a synthetic sample |
| Normalized records | Common report shape with unverified derived facts |
| Root-cause correlation | Six families, family-level pattern IDs and graph edges |
| Six detection engines | A authorization, B resource, C content, D protocol, E logic, F patch regression |
| Versioned rules | 70 approved seed rules at `1.0.0`; proposals at `0.1.0`; approval publishes `1.x.0` |
| Human approval | Named reviewer and note required; automated approval refused |
| Regression fixtures | 70 positive and 70 negative local fixtures; results persisted |
| Evidence on findings | One to six evidence items plus evidence hash and finding link |
| Scan integration | `vpi` module in full, deep and comprehensive profiles |
| API | `/api/vpi/*` overview, reports, patterns, graph, sources, ingest, analyze, proposals, rules, tests, runs, monitor, findings, history and prioritized views |
| UI | `#/vpi` workspace using real API data |
| Tenant isolation | All 11 tables, all store queries and API tests |
| No AI dependency | Deterministic templates, matching and prioritization |

## 3. Files

Created:

- `apex/migrations/0010_vpi.sql`
- `apex/vpi/__init__.py`
- `apex/vpi/models.py`
- `apex/vpi/catalog.py`
- `apex/vpi/engines.py`
- `apex/vpi/rules.py`
- `apex/vpi/normalize.py`
- `apex/vpi/connectors.py`
- `apex/vpi/store.py`
- `apex/vpi/pipeline.py`
- `apex/vpi/scanner.py`
- `apex/vpi/routes.py`
- `apex/api/static/vpi.js`
- `apex/lab/fixtures/vpi/intel_sample.json`
- `tests/test_vpi.py`
- Seven `docs/VPI_*.md` files

Changed:

- `apex/scanner.py`: register and profile the `vpi` module.
- `apex/catalogue.py`: register `VPI-CASE-001`.
- `apex/store.py`: keep the shared `vpi` context.
- `apex/cli.py`: `apex vpi` command group.
- `apex/api/app.py`: register VPI routes and module metadata.
- `apex/api/static/index.html`, `app.js`, `app.css`: VPI workspace entry, route
  and styles.

## 4. Data and rules

- 70 catalogue patterns: A 13, B 11, C 12, D 17, E 10, F 7.
- 70 approved seed rules, one per pattern, mirrored to `detection_rules` as
  `RULE_ID@VERSION`.
- 6 root-cause families.
- 70 positive and 70 negative embedded fixtures.
- Twelve required manifestations are covered, including cross-tenant access,
  UI/API mismatch, IDOR, IPv4-mapped IPv6, path canonicalization, SVG, markdown,
  Mermaid, XXE, race condition, refund abuse, incomplete patch and variant.
- All derived root-cause text is marked `reported_summary_unverified`.
- A finding stays `POTENTIAL`. `VPI-CASE-001` has `can_confirm=False`.

## 5. How to run

```bash
cd repo/apex-platform

# Tests
.venv/bin/pytest -q tests/test_vpi.py
node --check apex/api/static/vpi.js

# CLI
.venv/bin/python -m apex.cli vpi --help
.venv/bin/python -m apex.cli vpi sources --tenant default
.venv/bin/python -m apex.cli vpi ingest sample --tenant default
.venv/bin/python -m apex.cli vpi analyze --tenant default
.venv/bin/python -m apex.cli vpi proposals --tenant default
.venv/bin/python -m apex.cli vpi review <PROPOSAL_ID> --decision approve --reviewer "Analyst Name" --note "Reviewed evidence and fixtures"
.venv/bin/python -m apex.cli vpi priority --tenant default
```

API base path: `/api/vpi`. Tenant header: `X-VPI-Tenant`. The default tenant is
`default`.

UI: open APEX and select Intelligence -> Vulnerability intelligence, or use
`#/vpi`.

Scan with supplied safe cases:

```bash
apex scan <authorized-target> --profile full --vpi-cases /path/to/cases.json
```

`cases.json` is either a list of observation bundles or `{"cases": [...]}`.
The file contains data only. The rule path makes no request.

## 6. Verification

Observed:

- `tests/test_vpi.py`: `32 passed, 1 warning`.
- `node --check` on `vpi.js` and `app.js`: pass.
- All 70 embedded rules: pass.
- TPR 1.0, FPR 0.0, FNR 0.0, evidence completeness 1.0 for all 70.
- Detection latency median 0.0117 ms; execution cost median 0.0234 ms (local
  in-process fixtures).
- Synthetic sample ingest: 7 records, 7 normalized, about 43 ms.
- Overview after sample: 7 reports, 5 patterns, 9 sources, 70 active rules.
- Scan smoke: one `VPI-AUTHZ-001` `POTENTIAL` finding with evidence and one
  `vpi_finding_links` row.
- Existing `tests/test_core.py` and `tests/test_edgecases.py`: 26 passed.
- One wider test fails because the optional `reportlab` package is absent. This
  affects the unrelated PDF export route, not VPI.
- Browser check at 1440, 500 and 390 pixel widths: all eight VPI tabs loaded;
  sample ingest, report filter, graph focus and gap analysis worked; no console
  errors or failed requests.

Not verified:

- No live source API call. Connector tests are mocked.
- No live VPI lab adapter.
- No automated browser test suite.
- No PostgreSQL or load test.

## 7. Deviations and limitations

1. **No live lab adapter.** Rules evaluate observation bundles from a scan,
   `api_authz`, or a local fixture. The lab adapter is an extension point.
2. **Mocked connectors.** The request, normalization and error paths are tested,
   but live schemas and rate limits are not. Run a small live ingest before
   relying on a source.
3. **Trusted tenant header.** `X-VPI-Tenant` is a single token after normal API
   authentication. It is not mapped to a per-user tenant.
4. **Finite catalogue.** Coverage numbers are against the 70-pattern catalogue,
   not all vulnerability classes.
5. **Evidence hash is not signed.** It detects accidental change, not a
   database-level attacker.
6. **Manual browser coverage only.** The main tabs, sample ingest, filters and
   graph were checked in a browser. No automated browser test covers every
   action.
7. **SQLite tested only.** The schema is portable, but no PostgreSQL run was
   done.
8. **No scheduler.** Ingest, normalize and analyze are operator- or API-driven.

## 8. Next steps

1. Run one bounded live ingest for each enabled source in a staging deployment.
2. Add an automated browser test for the main VPI workflow.
3. Add a per-user tenant mapping at the API boundary.
4. Add a scheduled ingest and analysis job with a job lock.
5. Add a live VPI lab adapter with explicit scope and resource limits.
6. Install the optional PDF dependency if PDF export is required.
7. Run a PostgreSQL migration and tenant-isolation test.
8. Review the 70 seed rules with the security team and replace any template
   text that does not match local policy.

## 9. Conclusion

The subsystem is integrated, tested offline, tenant-scoped and gated by human
review. It meets the requested functional scope with the limitations listed
above. The work is not committed in the repository working tree, and no
deployment was made.
