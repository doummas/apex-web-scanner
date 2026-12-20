# VPI Test Results

Test date: December 2026. Environment: Python 3.12 virtual environment,
SQLite test databases, local synthetic fixtures only. No live external API was
called.

## 1. Main command

```bash
.venv/bin/pytest -q tests/test_vpi.py
```

Result:

```text
32 passed, 1 warning in 15.46s
```

The warning is non-blocking and does not fail the suite. The VPI suite asserts
offline operation and uses mocked HTTP for every connector.

Node syntax checks:

```bash
node --check apex/api/static/vpi.js
node --check apex/api/static/app.js
```

Both passed.

## 2. What the suite covers

| Area | Evidence |
|---|---|
| Six engines | Every engine has passing built-in rules |
| Built-in rules | 70 approved, versioned rules seeded and mirrored |
| Required patterns | 12 required manifestations are present and tested |
| Rule safety | Unsafe and incomplete rules are rejected |
| Offline engines | Network calls are blocked while all rules run |
| Engine D | No connection to a restricted service for verification |
| Normalization | Derived summaries stay `reported_summary_unverified` |
| Root-cause correlation | UI/API, cross-tenant and IDOR share a family without merging classes |
| Ingest | Re-ingest is idempotent; sample rows are labeled synthetic |
| Graph | CVE, CWE, product, pattern, rule, proposal and finding nodes connect; focus works |
| Connectors | Mocked NVD, KEV, OSV, GitHub, CERT and HackerOne responses normalize |
| HackerOne | Credentials required; private/non-disclosed reports skipped |
| XML/offline | DTD/ENTITY rejected; offline mode refuses network |
| API ingest | Only catalogue source IDs are accepted; disabled/offline sources refuse |
| Pipeline | Gap -> proposal -> validation -> pending review -> human approval -> publication |
| Negative fixtures | A failed fixture blocks submission and approval |
| Review state | Approval only from `pending_review` |
| Rule execution | Published rule matches positive and stays quiet on negative |
| Prioritization | Transparent factors; bounty is ignored |
| Scan lifecycle | VPI runs in a real scan, emits a finding, evidence and a finding link |
| Scan negatives | Negative case is quiet; empty case set is skipped |
| `api_authz` adapter | Existing authorization observations become Engine A cases |
| Profiles | Full, deep and comprehensive profiles expose `vpi` |
| Tenant isolation | Two tenants do not share reports, patterns, proposals, tests, events or rules |
| API workflow | Persisted data, filters, tenant header, disabled source and review flow |
| Findings API | Linked VPI finding appears in the API |
| Frontend wiring | `#/vpi` workspace calls real endpoints and has no mock data |

## 3. Embedded rule metrics

Measured by running `run_embedded_tests` on all 70 built-in rules:

| Metric | Result |
|---|---|
| Rules passed | 70 of 70 |
| Positive fixtures | 70 |
| Negative fixtures | 70 |
| True positive rate | 1.0 for every rule |
| False positive rate | 0.0 for every rule |
| False negative rate | 0.0 for every rule |
| Evidence completeness | 1.0 for every rule |
| Detection latency, min | 0.0043 ms |
| Detection latency, median | 0.0117 ms |
| Detection latency, max | 0.2565 ms |
| Execution cost, min | 0.0087 ms |
| Execution cost, median | 0.0234 ms |
| Execution cost, max | 0.5130 ms |

These numbers measure deterministic in-process evaluation of local fixtures.
They are not a measure of real-world detection quality or scan speed. A perfect
score on 70 synthetic pairs does not prove coverage of unknown vulnerabilities.

## 4. Sample ingest and analysis

Observed on a local SQLite database with the synthetic sample:

| Step | Observed result |
|---|---|
| `pipeline.ingest_source("sample")` | 7 new records, 7 normalized, about 43 ms |
| Overview after sample | 7 reports, 5 patterns, 9 sources, 70 active rules, 18 events |
| Reports by engine | A 3, B 1, D 1, E 1, F 1 |
| `pipeline.gap_analysis` | 70 active rules, 70 catalogue patterns, 0 uncovered |
| Gap analysis time | about 20 ms |
| Sample records | Marked synthetic and unverified |

Because all 70 catalogue rules are seeded as active, gap analysis on the sample
creates no proposals. The proposal workflow was tested separately by removing
an active rule or by creating a proposal directly. The approval test published
version `1.1.0` after a `1.0.0` rule existed.

## 5. Scan integration observation

A scan run with one positive VPI case produced:

- one finding for rule `VPI-AUTHZ-001`;
- state `POTENTIAL`;
- two evidence observations in that scan context;
- a `VPI-CASE-001` test entry with status `executed`;
- one row in `vpi_finding_links`.

A negative case produced no VPI finding. An empty case set marked
`VPI-CASE-001` as `skipped` and made no rule evaluation.

## 6. API workflow observation

The API test exercises the persisted workflow:

1. overview and reports return seeded data for the tenant;
2. proposals can be filtered by status;
3. validation records a test;
4. submission moves to `pending_review`;
5. approval without a human reviewer is refused;
6. approval publishes a version and the rule becomes active;
7. a second tenant sees none of the first tenant's records;
8. a disabled source reports a source-specific 409;
9. `GET /api/vpi/findings` returns the linked scan finding.

## 7. Existing tests and one unrelated failure

```bash
.venv/bin/pytest -q tests/test_core.py tests/test_edgecases.py
```

Result: `26 passed`.

The wider command that includes `tests/test_source_db_api.py` has one failure:
`test_api_flow` expects PDF export, but the optional `reportlab` package is not
installed (`pdf = ["reportlab>=4"]` in `pyproject.toml`). The API returns 501
with "PDF export requires the optional 'reportlab' package". This is an
environment/dependency issue, not a VPI code failure. HTML, JSON and SARIF
reports returned 200 in a direct check. No PDF export test passed.

## 8. Browser workspace check

The `#/vpi` workspace was opened in a full browser against a local APEX server
with a fresh SQLite database. Checks used 1440x1000, 500x659 and 390x844
viewports.

| Check | Observed result |
|---|---|
| All eight tabs | Overview, Intelligence, Root-cause patterns, Detection coverage, Rule proposals, Regression tests, Relationship graph and Pipeline history loaded |
| Tab errors | None; no page error, failed request, or console error except the existing favicon 404 |
| Sample ingest button | 7 records, 5 patterns; the dashboard counts updated |
| Report severity filter | `critical` returned 1 record |
| Graph focus | `CVE-2099-0002` returned 4 nodes and 4 edges |
| Run gap analysis | Completed with 0 new proposals because all 70 rules are active |
| Narrow widths | 390 and 500 pixel views had no document-level horizontal overflow |

The check found and fixed three visual defects: tab labels were clipped at
narrow widths, the overview and intelligence tables had too many columns and
squeezed titles, and long history values caused horizontal overflow. The
current screenshot is `docs/vpi-workspace.png`.

## 9. Not verified

- No live connector call was made. All connector tests use mocked responses.
- No live VPI lab adapter exists; rule tests use synthetic bundles.
- No automated browser test suite was added. The browser check was manual.
- No load, concurrency or long-running ingest test was run.
- No PostgreSQL run was performed.
- The optional PDF dependency was not installed, so the unrelated PDF path was
  not re-tested.

## 10. How to repeat

```bash
cd repo/apex-platform
.venv/bin/pytest -q tests/test_vpi.py
node --check apex/api/static/vpi.js

# Rule metrics only.
.venv/bin/python - <<'PY'
import statistics
from apex.vpi.rules import builtin_rules
from apex.vpi.engines import run_embedded_tests
out = [run_embedded_tests(r) for r in builtin_rules()]
print(len(out), {r["status"] for r in out})
print("TPR", {r["tpr"] for r in out}, "FPR", {r["fpr"] for r in out})
print("latency", min(r["detection_latency_ms"] for r in out),
      statistics.median(r["detection_latency_ms"] for r in out),
      max(r["detection_latency_ms"] for r in out))
PY
```
