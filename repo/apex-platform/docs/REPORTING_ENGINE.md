# Reporting engine

APEX has one integrated reporting engine under `apex/reporting`. It reads the persisted scan record produced by a real scan, enriches it without changing finding state, and renders the same model as JSON, Markdown, HTML, SARIF 2.1.0, PDF, CSV or DOCX. There is no separate reporting application and no second findings database.

Version 0.11.0 extends the existing engine rather than replacing it. The eight original templates and five original formats remain available. Their identifiers continue to work, and the backward-compatible `apex-report/1` schema is unchanged.

## Truth rules

- Missing values are rendered as `Not recorded` or `Not verified`. They are not filled by an AI model.
- A finding state is never promoted by the report layer.
- A confirmed finding must still satisfy its verification policy; a report does not turn a scanner observation into exploitation.
- A finding absent from a later scan is `not_observed`, not `resolved`. Resolution requires positive remediation verification, which this engine does not invent.
- CVE identifiers are shown only when they are already recorded on the finding or its advisory correlation. The report generator never creates a CVE identifier.
- Research candidates remain research candidates. They are never counted as confirmed vulnerabilities.
- Severity, confidence, exploitation status, exploitation probability and business risk are separate fields.
- When CVSS is absent, the report names the impact metrics that were not recorded instead of calculating or guessing a score.
- Root-cause statements derived from a weakness class are labelled `INFERRED`; they are not presented as established fact.
- Discovery provenance is built from the persisted asset graph, test results, evidence, findings and verification attempts. If a record is absent, the report says the provenance is incomplete.
- Evidence is sealed and redacted at collection time. Reports do not expose raw sensitive evidence or detected secret values.
- Section, template, domain and filter selection changes presentation only. Stored findings and their state are never rewritten.
- A domain template with no recorded findings states that absence explicitly. It does not present the absence as evidence that the domain is secure.
- Narrative statements are deterministic and linked to stored evidence. Inferences are marked `human_review_required`; generated prose cannot upgrade verification state or create technical evidence.

## Structured report model

`apex/reporting/model.py` enriches every finding with:

| Area | Contents |
|---|---|
| Identification | finding ID, rule, category, CWE, OWASP, MITRE, CVE references, state, first seen, last observed |
| Affected component | asset, target domain, IP address, application, URL, endpoint, HTTP method, parameter, file, line, function, plugin, theme, component version, affected software version |
| Detection | module, rule version, assessment mode, detection method, detection timestamp, evidence source, detection rationale, test conditions, execution status, initial observation |
| Verification | state rationale, reproduction status, independent evidence count and corroboration, confidence explanation, false-positive considerations, known limitations, recorded verification attempts, verification method, manual-review flag |
| Root cause | observed basis, inferred weakness-class explanation or an explicit not-established result |
| Impact and risk | severity and rationale, confidence, exploitation status and probability, business risk, attack prerequisites, authentication and user-interaction requirements, scope and asset-importance considerations, CVSS score/version/vector/source or an explicit missing-metrics explanation, EPSS and CISA KEV when recorded, risk-calculation explanation |
| Remediation | immediate mitigation, permanent fix, secure example, patch, fixed version, vendor advisory, verification after remediation, regression prevention |
| Intelligence | recorded CVE references and product references |
| Reproduction | test environment, target component, preconditions, required authorization, endpoint/location, HTTP method, parameter, recorded safe procedure, expected secure behavior, actual observed behavior, outcome, reproducibility limitations, additional evidence required |
| Evidence | sealed summary, source, collection time, SHA-256 integrity hash, redacted detail |
| Provenance | per-field labels: `OBSERVED`, `DERIVED`, `INFERRED`, `HYPOTHESIS`, `VERIFIED`, `NOT_RECORDED` |
| Discovery | per-finding steps with timestamps, result and provenance completeness |

The backward-compatible report schema remains `apex-report/1`; new data is additive. The existing `findings` fields remain present, with the enriched model under each finding's `report` key. Report model version 3.0 records the generating APEX version, template identity, applied sections, domain scope and generation time.

## Templates

Twenty-one templates select the appropriate view of the same stored data:

1. `technical` - complete technical assessment (default).
2. `executive` - summary, priority findings, coverage position and limitations.
3. `finding` - one finding; requires `finding_id`.
4. `bug_bounty` - finding detail oriented toward a reproducible submission.
5. `web_application` - web and API findings with application context.
6. `api_security` - API-scoped findings and API inventory context.
7. `wordpress` - WordPress inventory and WordPress-scoped findings.
8. `network` - network and DNS findings with asset inventory.
9. `dns_email` - DNS, domain and email-authentication findings.
10. `cloud` - cloud-scoped findings and asset context.
11. `container` - container and Kubernetes findings.
12. `source_audit` - source/code findings with source intelligence.
13. `supply_chain` - source and software-composition findings.
14. `mobile` - mobile-scoped findings.
15. `identity` - identity and access findings.
16. `ai_llm` - AI and LLM security findings.
17. `edge_research` - edge-case and business-logic research.
18. `research` - research findings only; still not confirmed vulnerabilities.
19. `remediation_plan` - remediation and verification planning.
20. `retest_comparison` - historical comparison and verification status.
21. `coverage` - executed versus unexecuted tests and limitations.

Domain templates read `TEMPLATE_DOMAINS`: they narrow the eligible finding domains without rewriting the scan. If no eligible finding exists, the report includes an explicit absence statement and the total number of scan findings excluded by the template. The original templates retain all-finding behaviour unless their existing definition says otherwise.

Each template declares a default section set. The 21 available sections cover summary, evidence-linked narrative, scope, methodology, findings, dossiers, evidence, verification, root cause, remediation, technologies, assets, application architecture, WordPress inventory, source intelligence, timeline, coverage, limitations, comparison, report quality and appendix. A caller can include or exclude sections; every section's inclusion state is recorded in the report. Excluding a section never deletes a finding or changes the summary.

## Filters, branding and saved profiles

The report can be filtered by asset substring, state, severity, confidence and first-seen date range. Filters change presentation only; they never alter stored findings. The selection block records both the included count and the total stored finding count.

Optional branding supports organization, project, classification, footer and a validated hex primary colour. Branding is presentation metadata and cannot add technical claims.

Report profiles are persisted in the `report_profiles` table (migration 0007). A profile stores a name, template, format, section list, filters, branding and sealed-evidence visibility. Profiles are available through the API and the report centre. A saved profile supplies its template when the request does not explicitly name one; an explicit request template still wins. Profiles do not modify findings.

```text
GET    /api/report-profiles
POST   /api/report-profiles
PUT    /api/report-profiles/{id}
DELETE /api/report-profiles/{id}
```

## Narrative and dossiers

The narrative generator uses persisted scan information only. It produces three statement classes:

- observations, linked to stored counts or evidence;
- inferences, explicitly labelled and flagged for human review;
- limitations, including incomplete coverage and unexecuted tests.

Every item has an `evidence_basis` and source references. An empty scan states that no findings were produced by the executed tests and that this is not evidence of absence. The narrative does not invent a compromise, exploitation outcome or remediation success.

Finding dossiers expose the same enriched fields as the structured model: identification, affected component, detection, verification, root cause, impact, remediation, reproduction, evidence and provenance. Where a source record is absent, the PDF and DOCX omit the source-code context block rather than printing empty field names. Where it exists, missing subfields are shown as `Not recorded`.

## Scan timeline

`build_timeline()` derives a chronological timeline from persisted records:

- scan start and finish;
- module start and finish, with duration where both timestamps exist;
- test execution results;
- finding recording;
- evidence collection;
- recorded verification attempts.

Each event carries a UTC timestamp, timezone, module, operation, asset, result, related finding, duration, evidence reference and provenance. The timeline is available in JSON/HTML and through `GET /api/scans/{id}/timeline` with module, asset, finding and free-text filters. The engine does not create synthetic events to fill gaps.

## Historical comparison

`compare_scans(baseline, current)` reports new, changed, unchanged and not-observed findings, plus asset, technology and endpoint changes and coverage differences. It deliberately returns an empty `resolved` list: absence from a later scan is not proof of remediation.

## Report quality checks

`validate_report()` runs before export and records errors, warnings and informational issues. Checks cover required fields, valid state/severity/confidence values, CVE and CWE formats, evidence presence for confirmed findings, evidence integrity hashes, possible unredacted secrets, timestamps, duplicate IDs, schema and summary consistency, remediation presence and discovery provenance. Version 0.11.0 adds checks for the generating application version, template identity, section catalogue integrity, domain-scope statements, narrative evidence basis, inference review flags and evidence visibility policy. The report includes the result under `quality`; issues are not silently fixed.

## HTML and PDF

The HTML report is a self-contained interactive document with:

- assessment summary cards and coverage;
- the evidence-linked narrative and domain-scope statement;
- search and state/severity filters;
- expandable finding sections for detection, verification, reproduction, root cause, risk, remediation, evidence and methodology;
- full scan timeline;
- report quality issues and limitations;
- branding and section selection;
- print styling.

PDF export uses the same validated report model through ReportLab Platypus. It is not a dashboard screenshot. PDF support requires the optional dependency:

```bash
pip install -e ".[pdf]"
```

If ReportLab is unavailable, the API returns HTTP 501 with an explicit message instead of producing a fake PDF.

## CSV and DOCX

CSV export contains the same finding records in a tabular form. Text values beginning with `=`, `+`, `-` or `@` are prefixed with an apostrophe so a spreadsheet does not execute them as formulas. The stored finding value is not changed.

DOCX export uses real Word headings, tables, severity labels, evidence and a monospaced source-location paragraph. It is generated from the report model and is never a screenshot. It requires the optional dependency:

```bash
pip install -e ".[docx]"
```

If `python-docx` is unavailable, the export reports that the dependency is missing rather than returning an empty or fabricated document. DOCX output does not add technical evidence that the scanner did not collect.

## API and CLI

```bash
apex report <scan_id> --fmt html --template technical --out report.html
apex report <scan_id> --fmt pdf --template executive --out report.pdf
apex report <scan_id> --fmt docx --template source_audit --out report.docx
apex report <scan_id> --fmt csv --out findings.csv
apex report <scan_id> --fmt json --template finding --finding APX-... --out finding.json
apex report <scan_id> --fmt html --compare <baseline_scan_id> --out comparison.html
apex report-templates
```

```text
GET /api/reports/templates
GET /api/scans/{id}/report/{fmt}?template=technical&finding_id=...&compare_to=...
GET /api/scans/{id}/report/{fmt}?profile_id=...&sections=summary,findings&branding={"organization":"..."}
GET /api/scans/{id}/timeline?module=...&asset=...&finding_id=...&q=...
GET /api/scans/{id}/compare/{baseline_id}
GET /api/report-profiles
GET /api/modules
```

Report endpoints accept `asset`, `state`, `severity`, `confidence`, `since`, `until`, `include_evidence=false`, `sections` and `branding`. The evidence toggle only hides the display of sealed/redacted evidence; raw sensitive evidence is never exposed through the report API.

The dashboard exposes the same controls, including section checkboxes, format selection, finding selection, historical comparison, timeline filters, date/asset filters, branding, the sealed-evidence toggle and server-persisted report profiles.

## Verification of this release

- Full backend suite: 360 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite). The count includes the DOCX source-formatting and PDF source-absence regression tests.
- Frontend browser suite: 7 passed, including mobile no-overflow checks for `/modules`.
- Example regeneration: `python scripts/gen_examples.py` produced four laboratory scans and 21 template previews. All 21 manifest entries passed quality evaluation. No example contains tool version 0.4.0.
- Reporting benchmark on persisted WordPress scan `7d1832d4f05c` (18 findings, three runs, medians): JSON 0.0063 s, Markdown 0.0034 s, HTML 0.0050 s, SARIF 0.0002 s, PDF 0.1450 s, CSV 0.0030 s, DOCX 0.3718 s. This is a reporting-engine regression measurement, not scanner capacity.
- Manual inspection covered HTML, PDF and DOCX layout, including source-code formatting, missing-value wording and mobile module-control layout.

## Remaining limitations

- Timeline events are derived from existing persisted execution records; there is no separate immutable event stream for every internal scanner operation.
- CVE enrichment is limited to identifiers, CVSS and references already persisted with the finding/advisory. Report generation performs no live provider lookup.
- Root-cause analysis is necessarily limited by the scanner's evidence. It explicitly reports when the implementation cause was not established.
- PDF and DOCX layout is generated from report data, but very long evidence excerpts can span pages; neither is a pixel-identical rendering of the HTML.
- Report filters and sections do not change the underlying finding count or stored scan record.
- CSV formula protection is a display guard, not a substitute for reviewing exported files before opening them in a spreadsheet.
- DOCX and PDF require optional dependencies. Their absence is reported honestly, not worked around with fabricated output.
- The reporting benchmark uses one persisted synthetic laboratory scan on SQLite. It is a regression measurement, not a capacity or real-world performance claim.
