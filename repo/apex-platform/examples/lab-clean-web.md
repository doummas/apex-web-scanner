# APEX Complete technical security assessment Report

- Target: `http://127.0.0.1:33189`
- Profile: web
- Status: completed
- Scan ID: 10fdfcaa05e0
- Scan tool version: 0.11.0
- Generated: 2026-12-19T23:51:51Z
- Template: Complete technical security assessment

> This report lists observations from the tests that were actually executed (see coverage). Absence of findings does not mean the target is secure. POTENTIAL findings require manual review.

## Scope and authorization

- Allowed domains: []
- Allowed CIDRs: ['127.0.0.0/8']
- Exclusions: [] []
- Mode: 5
- Max RPS: 50.0, concurrency: 4
- Authorized by: apex-quality

## Summary

Total findings: 0

| State | Count |
|---|---|
| CONFIRMED | 0 |
| POTENTIAL | 0 |
| INFORMATIONAL | 0 |
| RESEARCH_CANDIDATE | 0 |
| RESEARCH_VALIDATED | 0 |

| Severity | Count |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 0 |
| info | 0 |

Included in this template: 0 of 0 findings.

## Evidence-based assessment narrative

This narrative is deterministic and derived from persisted scan records. Statements labelled inference require human review and do not change finding state.

- **Observation:** APEX recorded an assessment of http://127.0.0.1:33189 using the web profile with final status completed. (basis: scan.target, scan.profile, scan.status).
- **Observation:** Module execution outcomes were: done 9. (basis: scan.modules).
- **Observation:** Recorded test outcomes were: executed 15, not_applicable 6. A test outcome is a scanner execution result, not a vulnerability conclusion. (basis: scan.test_runs).
- **Limitation:** No findings were produced by the executed tests. This is not evidence of absence; coverage and limitations must be reviewed. (basis: scan.findings).
- **Limitation:** Coverage gaps recorded by domain: ai: 4 not run, 0 not applicable; api: 9 not run, 0 not applicable; blockchain: 2 not run, 0 not applicable; cicd: 1 not run, 0 not applicable; cloud: 5 not run, 0 not applicable; container: 5 not run, 0 not applicable; database: 6 not run, 0 not applicable; desktop: 3 not run, 0 not applicable. (basis: scan.coverage.domains).
- **Observation:** Coverage records 15 executed tests of 153 implemented tests, with 132 recorded as not run. (basis: scan.coverage.totals).

## Findings

No findings were produced by the executed tests. This is not a statement that the target is secure.

## Technologies

| Product | Version | Status | Confidence |
|---|---|---|---|
| lab | - | unknown | low |

## Application intelligence

Generated from recorded page, resource, form, endpoint, technology, control and test observations. Hyphens do not imply a vulnerability.

### Inventory summary

| Item | Count |
|---|---|
| pages discovered | 15 |
| pages observed | 15 |
| pages not visited | 0 |
| pages blocked | 0 |
| pages failed | 0 |
| resources | 1 |
| third party resources | 0 |
| forms | 4 |
| post forms | 2 |
| endpoints | 19 |
| observed endpoints | 18 |
| documented endpoints | 0 |
| inferred endpoints | 1 |
| technologies | 1 |
| api documents | 0 |
| controls | 9 |
| hypotheses | 1 |
| authorization observations | 0 |
| assumptions | 6 |

### Website sitemap

- `/` [observed] — — Lab (source: target, observed: 2026-12-19T23:51:48Z)
- `/comments` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/dom` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/fetch` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/file` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/greet` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/item` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/lookup` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/merge` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/ping` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/profile` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/redir` [observed] — — Lab (source: link, observed: 2026-12-19T23:51:48Z)
- `/reset` [observed] —  (source: link, observed: 2026-12-19T23:51:48Z)
- `/search` [observed] —  (source: link, observed: 2026-12-19T23:51:49Z)
- `/upload` [observed] —  (source: link, observed: 2026-12-19T23:51:49Z)

### Endpoint inventory

| Method | URL | Provenance | Sources | Parameters |
|---|---|---|---|---|
| GET | `http://127.0.0.1:33189/` | observed | crawler | - |
| UNKNOWN | `http://127.0.0.1:33189/api/v1/users` | inferred | js-analysis | - |
| GET | `http://127.0.0.1:33189/comments` | observed | crawler | - |
| POST | `http://127.0.0.1:33189/comments` | observed | form-markup | text |
| GET | `http://127.0.0.1:33189/dom` | observed | crawler | - |
| GET | `http://127.0.0.1:33189/fetch?url=http%3A%2F%2Fexample.invalid%2F` | observed | crawler | url |
| GET | `http://127.0.0.1:33189/file?name=readme.txt` | observed | crawler | name |
| GET | `http://127.0.0.1:33189/greet?name=x` | observed | crawler | name |
| GET | `http://127.0.0.1:33189/item?id=1` | observed | crawler | id |
| GET | `http://127.0.0.1:33189/lookup?dn=a&name=b&u=1` | observed | crawler | dn, name, u |
| GET | `http://127.0.0.1:33189/merge?a=1` | observed | crawler | a |
| GET | `http://127.0.0.1:33189/ping?host=127.0.0.1` | observed | crawler | host |
| GET | `http://127.0.0.1:33189/profile` | observed | crawler | - |
| GET | `http://127.0.0.1:33189/redir?url=%2F` | observed | crawler | url |
| GET | `http://127.0.0.1:33189/reset` | observed | crawler | - |
| GET | `http://127.0.0.1:33189/search` | observed | form-markup | q |
| GET | `http://127.0.0.1:33189/search?q=test` | observed | crawler | q |
| GET | `http://127.0.0.1:33189/upload` | observed | crawler | - |
| POST | `http://127.0.0.1:33189/upload` | observed | form-markup | csrf_token, f |

### Application architecture graph

51 node(s), 74 edge(s). Edges labelled inferred were derived from references and were not executed.

```mermaid
graph LR
  nmap_16da2a5935fd2c["127.0.0.1:33189"]
  nmap_732ba365c6e138["Lab"]
  nmap_f85c31494cf557["/comments"]
  nmap_fa23935f92e0a2["/dom"]
  nmap_f0174cfdc1f204["/fetch"]
  nmap_0110c3555760ef["/file"]
  nmap_7e9e5f6500512c["/greet"]
  nmap_73c3d5f4de53ba["/item"]
  nmap_ab95703afb35d2["/lookup"]
  nmap_212473029d6c0e["/merge"]
  nmap_41a39a39d7a6c1["/ping"]
  nmap_2a34a63709ffac["/profile"]
  nmap_fbcf808bde5920["Lab"]
  nmap_68381a87281e43["/reset"]
  nmap_fe636b89755ac2["/search"]
  nmap_b61f191266b2b5["/upload"]
  nmap_e1b4f1b6b41848["/app.js"]
  nmap_cb976188df30e5["GET /search"]
  nmap_2ab062789d335c["POST /comments"]
  nmap_c3bfd145fd9955["GET /search"]
  nmap_fb0f955e6a1096["POST /upload"]
  nmap_0af0c01057f129["GET /"]
  nmap_dcb9f205fe85f3["UNKNOWN /api/v1/users"]
  nmap_70b89930719578["GET /comments"]
  nmap_4da3f341dbfa12["POST /comments"]
  nmap_4055db404e0fbe["GET /dom"]
  nmap_8f6363ff8ce1d8["GET /fetch"]
  nmap_1947c96b38c169["GET /file"]
  nmap_d0cdf21f886e80["GET /greet"]
  nmap_0c6586ce0d6e07["GET /item"]
  nmap_0490db28943558["GET /lookup"]
  nmap_4f82531b6d411d["GET /merge"]
  nmap_a698d8c946c8cf["GET /ping"]
  nmap_940e39be665ab0["GET /profile"]
  nmap_bdade55a366004["GET /redir"]
  nmap_1c2969bd80b6d0["GET /reset"]
  nmap_988e9eda4b6204["GET /search"]
  nmap_54870ffbb5ff08["GET /search"]
  nmap_7a537119cb4c74["GET /upload"]
  nmap_9a9d8742ecbdf6["POST /upload"]
  nmap_cf651e59b5e177["lab"]
  nmap_b8dda3e3416b37["Content-Security-Policy"]
  nmap_12807956082417["Strict-Transport-Security"]
  nmap_c0ad9c26c5d1bb["X-Frame-Options"]
  nmap_6b6e3e0ffd29d9["X-Content-Type-Options"]
  nmap_6043a38849f294["Referrer-Policy"]
  nmap_12134c9b797214["Permissions-Policy"]
  nmap_d16228487b2710["CSRF token or equivalent protection"]
  nmap_015e3e568415de["POST form without an observed CSRF token field"]
  nmap_2e4c1100ee12bc["Cookie transport and script-access attributes"]
  nmap_8d3b9fe2100b47["Mixed active/passive content"]
  nmap_16da2a5935fd2c -->|contains_page| nmap_732ba365c6e138
  nmap_16da2a5935fd2c -->|contains_page| nmap_f85c31494cf557
  nmap_16da2a5935fd2c -->|contains_page| nmap_fa23935f92e0a2
  nmap_16da2a5935fd2c -->|contains_page| nmap_f0174cfdc1f204
  nmap_16da2a5935fd2c -->|contains_page| nmap_0110c3555760ef
  nmap_16da2a5935fd2c -->|contains_page| nmap_7e9e5f6500512c
  nmap_16da2a5935fd2c -->|contains_page| nmap_73c3d5f4de53ba
  nmap_16da2a5935fd2c -->|contains_page| nmap_ab95703afb35d2
  nmap_16da2a5935fd2c -->|contains_page| nmap_212473029d6c0e
  nmap_16da2a5935fd2c -->|contains_page| nmap_41a39a39d7a6c1
  nmap_16da2a5935fd2c -->|contains_page| nmap_2a34a63709ffac
  nmap_16da2a5935fd2c -->|contains_page| nmap_fbcf808bde5920
  nmap_16da2a5935fd2c -->|contains_page| nmap_68381a87281e43
  nmap_16da2a5935fd2c -->|contains_page| nmap_fe636b89755ac2
  nmap_16da2a5935fd2c -->|contains_page| nmap_b61f191266b2b5
  nmap_732ba365c6e138 -->|navigates_to| nmap_f85c31494cf557
  nmap_732ba365c6e138 -->|navigates_to| nmap_fa23935f92e0a2
  nmap_732ba365c6e138 -->|navigates_to| nmap_0110c3555760ef
  nmap_732ba365c6e138 -->|navigates_to| nmap_7e9e5f6500512c
  nmap_732ba365c6e138 -->|navigates_to| nmap_73c3d5f4de53ba
  nmap_732ba365c6e138 -->|navigates_to| nmap_212473029d6c0e
  nmap_732ba365c6e138 -->|navigates_to| nmap_41a39a39d7a6c1
  nmap_732ba365c6e138 -->|navigates_to| nmap_2a34a63709ffac
  nmap_732ba365c6e138 -->|navigates_to| nmap_68381a87281e43
  nmap_732ba365c6e138 -->|navigates_to| nmap_fe636b89755ac2
  nmap_732ba365c6e138 -->|navigates_to| nmap_b61f191266b2b5
  nmap_fbcf808bde5920 -->|navigates_to| nmap_f85c31494cf557
  nmap_fbcf808bde5920 -->|navigates_to| nmap_fa23935f92e0a2
  nmap_fbcf808bde5920 -->|navigates_to| nmap_0110c3555760ef
  nmap_fbcf808bde5920 -->|navigates_to| nmap_7e9e5f6500512c
  nmap_fbcf808bde5920 -->|navigates_to| nmap_73c3d5f4de53ba
  nmap_fbcf808bde5920 -->|navigates_to| nmap_212473029d6c0e
  nmap_fbcf808bde5920 -->|navigates_to| nmap_41a39a39d7a6c1
  nmap_fbcf808bde5920 -->|navigates_to| nmap_2a34a63709ffac
  nmap_fbcf808bde5920 -->|navigates_to| nmap_68381a87281e43
  nmap_fbcf808bde5920 -->|navigates_to| nmap_fe636b89755ac2
  nmap_fbcf808bde5920 -->|navigates_to| nmap_b61f191266b2b5
  nmap_732ba365c6e138 -->|loads_resource| nmap_e1b4f1b6b41848
  nmap_fbcf808bde5920 -->|loads_resource| nmap_e1b4f1b6b41848
  nmap_732ba365c6e138 -->|contains_form| nmap_cb976188df30e5
  nmap_f85c31494cf557 -->|contains_form| nmap_2ab062789d335c
  nmap_fbcf808bde5920 -->|contains_form| nmap_c3bfd145fd9955
  nmap_b61f191266b2b5 -->|contains_form| nmap_fb0f955e6a1096
  nmap_732ba365c6e138 -->|requests_endpoint| nmap_0af0c01057f129
  nmap_e1b4f1b6b41848 -->|references_endpoint| nmap_dcb9f205fe85f3
  nmap_f85c31494cf557 -->|requests_endpoint| nmap_70b89930719578
  nmap_2ab062789d335c -->|submits_to| nmap_4da3f341dbfa12
  nmap_fa23935f92e0a2 -->|requests_endpoint| nmap_4055db404e0fbe
  nmap_f0174cfdc1f204 -->|requests_endpoint| nmap_8f6363ff8ce1d8
  nmap_0110c3555760ef -->|requests_endpoint| nmap_1947c96b38c169
  nmap_7e9e5f6500512c -->|requests_endpoint| nmap_d0cdf21f886e80
  nmap_73c3d5f4de53ba -->|requests_endpoint| nmap_0c6586ce0d6e07
  nmap_ab95703afb35d2 -->|requests_endpoint| nmap_0490db28943558
  nmap_212473029d6c0e -->|requests_endpoint| nmap_4f82531b6d411d
  nmap_41a39a39d7a6c1 -->|requests_endpoint| nmap_a698d8c946c8cf
  nmap_2a34a63709ffac -->|requests_endpoint| nmap_940e39be665ab0
  nmap_fbcf808bde5920 -->|requests_endpoint| nmap_bdade55a366004
  nmap_68381a87281e43 -->|requests_endpoint| nmap_1c2969bd80b6d0
  nmap_c3bfd145fd9955 -->|submits_to| nmap_988e9eda4b6204
  nmap_cb976188df30e5 -->|submits_to| nmap_988e9eda4b6204
  nmap_fe636b89755ac2 -->|requests_endpoint| nmap_54870ffbb5ff08
  nmap_b61f191266b2b5 -->|requests_endpoint| nmap_7a537119cb4c74
  nmap_fb0f955e6a1096 -->|submits_to| nmap_9a9d8742ecbdf6
  nmap_16da2a5935fd2c -->|uses_technology| nmap_cf651e59b5e177
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_b8dda3e3416b37
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_12807956082417
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_c0ad9c26c5d1bb
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_6b6e3e0ffd29d9
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_6043a38849f294
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_12134c9b797214
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_d16228487b2710
  nmap_015e3e568415de -->|concerns| nmap_2ab062789d335c
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_2e4c1100ee12bc
  nmap_16da2a5935fd2c -->|has_control_observation| nmap_8d3b9fe2100b47
```

### Red Team Intelligence Graph

| Path | Start | Status | Hypotheses |
|---|---|---|---|
| PATH-001 | `http://127.0.0.1:33189/` | observed | - |
| PATH-002 | `http://127.0.0.1:33189/comments` | observed | - |
| PATH-003 | `http://127.0.0.1:33189/dom` | observed | - |
| PATH-004 | `http://127.0.0.1:33189/fetch?url=http%3A%2F%2Fexample.invalid%2F` | observed | - |
| PATH-005 | `http://127.0.0.1:33189/file?name=readme.txt` | observed | - |
| PATH-006 | `http://127.0.0.1:33189/greet?name=x` | observed | - |
| PATH-007 | `http://127.0.0.1:33189/item?id=1` | observed | - |
| PATH-008 | `http://127.0.0.1:33189/lookup?dn=a&name=b&u=1` | observed | - |
| PATH-009 | `http://127.0.0.1:33189/merge?a=1` | observed | - |
| PATH-010 | `http://127.0.0.1:33189/ping?host=127.0.0.1` | observed | - |
| PATH-011 | `http://127.0.0.1:33189/profile` | observed | - |
| PATH-012 | `http://127.0.0.1:33189/redir?url=%2F` | observed | - |
| PATH-013 | `http://127.0.0.1:33189/reset` | observed | - |
| PATH-014 | `http://127.0.0.1:33189/search?q=test` | observed | - |
| PATH-015 | `http://127.0.0.1:33189/upload` | observed | - |
| PATH-016 | `http://127.0.0.1:33189/` | observed | - |
| PATH-017 | `http://127.0.0.1:33189/comments` | research_hypothesis | HYP-001 |
| PATH-018 | `http://127.0.0.1:33189/redir?url=%2F` | observed | - |
| PATH-019 | `http://127.0.0.1:33189/upload` | observed | - |
| PATH-020 | `http://127.0.0.1:33189/api/v1/users` | inferred | - |
| PATH-021 | `http://127.0.0.1:33189/comments` | research_hypothesis | HYP-001 |

Trust boundaries:

- Browser / server boundary (inferred): Boundary inferred from observed HTTP pages, forms or endpoints

### Security-control coverage

| Control | Result | Inspected | Tested | Notes |
|---|---|---|---|---|
| Content-Security-Policy | present | yes | no | CSP presence is an observation; policy strength was not tested. Presence does not prove correct enforcement. |
| Strict-Transport-Security | not_observed | yes | no | Strict-Transport-Security was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| X-Frame-Options | present | yes | no | Header presence is not proof that framing is blocked by every browser. Presence does not prove correct enforcement. |
| X-Content-Type-Options | present | yes | no | Header presence recorded; MIME sniffing behaviour was not exercised. Presence does not prove correct enforcement. |
| Referrer-Policy | present | yes | no | Header presence recorded; navigation behaviour was not exercised. Presence does not prove correct enforcement. |
| Permissions-Policy | not_observed | yes | no | Permissions-Policy was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| CSRF token or equivalent protection | token_observed_on_some_forms | yes | no | A hidden token is neither required nor sufficient; server-side enforcement and Origin/SameSite behaviour were not tested. |
| Cookie transport and script-access attributes | some_attributes_missing | yes | no | Secure/HttpOnly/SameSite presence was read from Set-Cookie attributes. Cookie value secrecy and session behaviour were not tested. Observed gaps: sessionid on http://127.0.0.1:33189/, profile on http://127.0.0.1:33189/profile, sessionid on http://127.0.0.1:33189/redir?url=%2F, sessionid on http://127.0.0.1:33189/search?q=test. |
| Mixed active/passive content | not_observed | yes | no | HTTP references on HTTPS pages were observed. Browser blocking or execution was not exercised. |

### Research hypotheses (unverified; not findings)

- **HYP-001 — POST form without an observed CSRF token field**
  - Status: unverified; confidence: low; CWE: CWE-352; asset: `http://127.0.0.1:33189/comments`
  - Observed: Form on http://127.0.0.1:33189/comments submits text to http://127.0.0.1:33189/comments without a hidden CSRF/nonce field in the observed markup.
  - Expected control: A server-validated anti-CSRF control, or an equivalent combination of Origin/Referer validation and SameSite cookies appropriate to the flow.
  - Unknown: Server-side CSRF enforcement, cookie SameSite behaviour, Origin/Referer checks and whether the action changes state were not established.
  - Verification: Review the handler and session cookie policy; then, with synthetic accounts and non-production records, compare an authenticated state-changing request with and without the token. Do not modify production records.

### Authorization matrix

No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.

### Security assumption ledger

| ID | Assumption | Basis | Impact | Status |
|---|---|---|---|---|
| ASM-001 | No browser runtime observations were recorded. | Browser capability status: Playwright Python package is not installed (ModuleNotFoundError). | Client-side routing, DOM state, JavaScript execution and browser-enforced controls were not established. | open |
| ASM-002 | No authorized test identities were supplied. | Authenticated and cross-identity behaviour was not exercised. | Authorization, access control and authenticated business logic remain unassessed. | open |
| ASM-003 | No API specification was recorded. | No OpenAPI/Swagger document was observed or parsed in this scan. | API operations not identified by crawling or JavaScript analysis remain unknown. | open |
| ASM-004 | No application source code was supplied. | Source and runtime correlation requires an authorized local codebase. | Server-side validation, route registration and data flow could not be reviewed. | open |
| ASM-005 | Security controls were inspected for presence, not tested for effectiveness. | Header, cookie and form attributes were observed; no control bypass or enforcement test was performed. | A present control may be misconfigured, and an absent header may be enforced elsewhere. | open |
| ASM-006 | A missing finding does not mean the application is secure. | Coverage is limited to executed tests against observed assets. | Do not infer security from absence of findings; review the coverage and this ledger. | open |

### Scan plan rationale

Registered: 153; selected: 46; decisions: {'context_not_observed': 107, 'needs_operator_input': 3, 'selected': 43}.

This plan explains applicability from recorded inventory. For crawl profiles, required asset types are enforced at test dispatch; rules whose context was not observed are skipped with the reason recorded in test runs. Discovery rules for API documents and WordPress detection are exempt so they can establish their own asset category. Scope and operator exclusions remain authoritative.

Selection does not expand scope. Every active test still passes through scope, request-budget and mode enforcement.


## Source code intelligence

- Projects: 0  Files: 0  Lines: 0  Languages: 0  Frameworks: 0
- Symbols: 0  Calls: 0  Data-flow paths: 0  Defects: 0  Source findings: 0



## Coverage

Coverage counts successfully executed tests among applicable implemented tests. No findings in a domain does not mean the domain is secure.

| Domain | Registered | Implemented | Executed | N/A | Not run | Coverage of applicable |
|---|---|---|---|---|---|---|
| ai | 4 | 4 | 0 | 0 | 4 | 0.0% |
| api | 11 | 11 | 2 | 0 | 9 | 18.2% |
| blockchain | 2 | 2 | 0 | 0 | 2 | 0.0% |
| cicd | 1 | 1 | 0 | 0 | 1 | 0.0% |
| cloud | 5 | 5 | 0 | 0 | 5 | 0.0% |
| container | 5 | 5 | 0 | 0 | 5 | 0.0% |
| database | 6 | 6 | 0 | 0 | 6 | 0.0% |
| desktop | 3 | 3 | 0 | 0 | 3 | 0.0% |
| dns | 3 | 3 | 0 | 3 | 0 | 0.0% |
| edge | 5 | 5 | 0 | 0 | 5 | 0.0% |
| ics | 2 | 2 | 0 | 0 | 2 | 0.0% |
| identity | 4 | 4 | 0 | 0 | 4 | 0.0% |
| mobile | 4 | 4 | 0 | 0 | 4 | 0.0% |
| network | 6 | 6 | 0 | 2 | 4 | 0.0% |
| nuclei | 2 | 2 | 0 | 0 | 2 | 0.0% |
| os | 4 | 4 | 0 | 0 | 4 | 0.0% |
| privacy | 2 | 2 | 0 | 0 | 2 | 0.0% |
| research | 9 | 9 | 0 | 0 | 9 | 0.0% |
| source | 14 | 14 | 0 | 0 | 14 | 0.0% |
| web | 31 | 31 | 13 | 1 | 17 | 43.3% |
| wireless_iot | 2 | 2 | 0 | 0 | 2 | 0.0% |
| wordpress | 28 | 28 | 0 | 0 | 28 | 0.0% |

## Report quality

- Passed: True
- Errors: 0
- Warnings: 0


## Limitations

- Static or version-based findings are never promoted to exploit-confirmed.
- Coverage counts only implemented tests; catalogue-only (planned) tests are listed as gaps.
- A finding not observed in a later scan is not automatically resolved; positive remediation verification is required.
- The application map contains only observations recorded during this scan.
- Discovered-but-unvisited pages are shown explicitly and were not assessed.
- Architecture and RTIG edges are labelled observed, declared, documented or inferred; inferred edges were not executed.
- Research hypotheses are not findings and are excluded from confirmed-vulnerability counts.
- Security-control presence was inspected; control effectiveness was not tested unless a test run states otherwise.
- No browser runtime observations were recorded; client-side behaviour remains untested.
- Authorization matrix cells are populated only from actual identity-based comparisons.
