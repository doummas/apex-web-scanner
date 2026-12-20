# APEX Complete technical security assessment Report

- Target: `http://127.0.0.1:46411`
- Profile: wordpress
- Status: completed
- Scan ID: 1879a93b3768
- Scan tool version: 0.11.0
- Generated: 2026-12-19T23:51:56Z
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

Total findings: 2

| State | Count |
|---|---|
| CONFIRMED | 0 |
| POTENTIAL | 0 |
| INFORMATIONAL | 2 |
| RESEARCH_CANDIDATE | 0 |
| RESEARCH_VALIDATED | 0 |

| Severity | Count |
|---|---|
| critical | 0 |
| high | 0 |
| medium | 0 |
| low | 0 |
| info | 2 |

Included in this template: 2 of 2 findings.

## Evidence-based assessment narrative

This narrative is deterministic and derived from persisted scan records. Statements labelled inference require human review and do not change finding state.

- **Observation:** APEX recorded an assessment of http://127.0.0.1:46411 using the wordpress profile with final status completed. (basis: scan.target, scan.profile, scan.status).
- **Observation:** Module execution outcomes were: done 10. (basis: scan.modules).
- **Observation:** Recorded test outcomes were: executed 22, not_applicable 11. A test outcome is a scanner execution result, not a vulnerability conclusion. (basis: scan.test_runs).
- **Observation:** The report selection contains 2 INFORMATIONAL findings; severity totals are 2 info. (basis: selected report findings).
- **Limitation:** Coverage gaps recorded by domain: ai: 4 not run, 0 not applicable; api: 9 not run, 0 not applicable; blockchain: 2 not run, 0 not applicable; cicd: 1 not run, 0 not applicable; cloud: 5 not run, 0 not applicable; container: 5 not run, 0 not applicable; database: 6 not run, 0 not applicable; desktop: 3 not run, 0 not applicable. (basis: scan.coverage.domains).
- **Observation:** Coverage records 22 executed tests of 153 implemented tests, with 120 recorded as not run. (basis: scan.coverage.totals).

## Findings

### [INFORMATIONAL] WordPress detected

- Rule: WP-DET-001  Severity: info  Confidence: medium
- Asset: `http://127.0.0.1:46411`  Component: `wordpress`
- CWE: -  CVE: -
- First seen: 2026-12-19T23:51:54Z  Last observed: 2026-12-19T23:51:54Z
- Observation: 5 independent signals: generator-meta, asset-paths, rest-discovery-link, rest-index, login-form
- Verification: 
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 5.
- Remediation: Keep WordPress core, plugins and themes updated; no remediation is required for being detected.
- Limitations: Informational inventory item

  - Evidence (note): generator-meta: meta generator names WordPress [http://127.0.0.1:46411] sha256=7166d5da5e19
  - Evidence (note): asset-paths: wp-content/wp-includes asset paths [http://127.0.0.1:46411] sha256=da0c9d326102
  - Evidence (note): rest-discovery-link: api.w.org link relation [http://127.0.0.1:46411] sha256=809325aa3cc8
  - Evidence (note): rest-index: REST index lists wp/v2 namespace [http://127.0.0.1:46411] sha256=37ce165913f3
  - Evidence (note): login-form: wp-login.php serves the WordPress login form [http://127.0.0.1:46411] sha256=d957cfe5e533

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:46411
- Endpoint: Not recorded
- HTTP method: Not recorded
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: wordpress
- Detection method: Multiple independent signals required
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:54Z
- Execution status: executed at 2026-12-19T23:51:54Z
- Evidence source: http://127.0.0.1:46411
- Detection rationale: INFORMATIONAL: state unchanged. Independent evidence items: 5.
- Test conditions: Multiple independent signals required

#### Verification

- Status: Informational observation; no vulnerability claim
- Reproduction: not_applicable
- Independent evidence items: 5
- Independent corroboration: 5 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Requires at least two independent signals (generator/asset paths/REST index/login form); a single mention is not enough.
- Known limitations: Informational inventory item
- Exploitation established: no

  - 2026-12-19T23:51:55Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:46411; wordpress profile
- Target component: wordpress
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: wordpress
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Multiple independent signals required. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: 5 independent signals: generator-meta, asset-paths, rest-discovery-link, rest-index, login-form
- Verification outcome: Informational observation; no vulnerability claim
- Reproducibility limitations: Informational inventory item
- Additional evidence required: At least two independent WordPress signals observed


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: info
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: medium
- Exploitation status: Not tested
- Exploitation probability: Not estimated
- Business risk: Not assessed by this scan
- Attack prerequisites: Not recorded
- Authentication requirements: Not recorded
- User interaction requirements: Not recorded
- Scope considerations: Not recorded
- Affected asset importance: Not recorded
- CVSS: Not recorded (version Not recorded)
- CVSS vector: Not recorded
- CVSS note: CVSS was not calculated. The impact metrics needed for a score (attack vector, attack complexity, privileges required, user interaction, scope, and confidentiality, integrity and availability impact) were not recorded for this finding.
- EPSS: Not recorded
- CISA KEV: Not recorded
- Risk calculation: Impact if the weakness is real; independent of confidence

#### Remediation

- Immediate mitigation: Not recorded
- Permanent fix: Keep WordPress core, plugins and themes updated; no remediation is required for being detected.
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: At least two independent WordPress signals observed
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `4140335a5d9c` note: generator-meta: meta generator names WordPress
  Source: `http://127.0.0.1:46411`  Collected: 2026-12-19T23:51:54Z  SHA-256: `7166d5da5e190ceff0fe369080a50782a38ec8b3b75b358f93b9070ff7ab205d`
- `c8828542e415` note: asset-paths: wp-content/wp-includes asset paths
  Source: `http://127.0.0.1:46411`  Collected: 2026-12-19T23:51:54Z  SHA-256: `da0c9d32610270b43d4173be26885b40fbf7d211240e75daab87f750740a0d97`
- `8d831fcd7749` note: rest-discovery-link: api.w.org link relation
  Source: `http://127.0.0.1:46411`  Collected: 2026-12-19T23:51:54Z  SHA-256: `809325aa3cc8b5ba66953d1014c14709f1f7389ca8138f88826a6746920d55db`
- `daada6bb4942` note: rest-index: REST index lists wp/v2 namespace
  Source: `http://127.0.0.1:46411`  Collected: 2026-12-19T23:51:54Z  SHA-256: `37ce165913f34d643acdad67619f360df5c21037f54caae4dd24b8d30cb3744e`
- `817f3676d1c4` note: login-form: wp-login.php serves the WordPress login form
  Source: `http://127.0.0.1:46411`  Collected: 2026-12-19T23:51:54Z  SHA-256: `d957cfe5e53363a5705d693881f0a4d1070c05a4deec5d71abb866fdb0c4fa06`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:54Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:54Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:54Z): Rule WP-DET-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:54Z): 5 independent signals: generator-meta, asset-paths, rest-discovery-link, rest-index, login-form
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:54Z): 5 evidence item(s): note
1. **Classification** (DERIVED, Not recorded): Recorded state INFORMATIONAL. INFORMATIONAL: state unchanged. Independent evidence items: 5.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [INFORMATIONAL] Custom REST route accepts POST: /apex-gallery/v1/items

- Rule: WP-REST-001  Severity: info  Confidence: medium
- Asset: `http://127.0.0.1:46411`  Component: `/apex-gallery/v1/items`
- CWE: -  CVE: -
- First seen: 2026-12-19T23:51:55Z  Last observed: 2026-12-19T23:51:55Z
- Observation: Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.
- Verification: 
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Remediation: Review permission_callback on custom routes
- Limitations: Cannot determine permission checks remotely

  - Evidence (http_exchange): listed in /wp-json/ index [http://127.0.0.1:46411/wp-json/] sha256=255b65857a0c

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:46411
- Endpoint: /apex-gallery/v1/items
- HTTP method: POST
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: wordpress
- Detection method: GET /wp-json/ and parse namespaces/routes; no user enumeration
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:55Z
- Execution status: executed at 2026-12-19T23:51:55Z
- Evidence source: http://127.0.0.1:46411/wp-json/
- Detection rationale: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Test conditions: GET /wp-json/ and parse namespaces/routes; no user enumeration

#### Verification

- Status: Informational observation; no vulnerability claim
- Reproduction: not_applicable
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Routes come from the site's own REST index; only route metadata is listed, no route is invoked with state-changing methods.
- Known limitations: Cannot determine permission checks remotely
- Exploitation established: no

  - 2026-12-19T23:51:55Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:46411; wordpress profile
- Target component: /apex-gallery/v1/items
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /apex-gallery/v1/items
- HTTP method: POST
- Parameter: Not recorded
- Safe reproduction procedure: GET /wp-json/ and parse namespaces/routes; no user enumeration. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.
- Verification outcome: Informational observation; no vulnerability claim
- Reproducibility limitations: Cannot determine permission checks remotely
- Additional evidence required: Route listed in the site's own REST index


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: info
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: medium
- Exploitation status: Not tested
- Exploitation probability: Not estimated
- Business risk: Not assessed by this scan
- Attack prerequisites: Not recorded
- Authentication requirements: Not recorded
- User interaction requirements: Not recorded
- Scope considerations: Not recorded
- Affected asset importance: Not recorded
- CVSS: Not recorded (version Not recorded)
- CVSS vector: Not recorded
- CVSS note: CVSS was not calculated. The impact metrics needed for a score (attack vector, attack complexity, privileges required, user interaction, scope, and confidentiality, integrity and availability impact) were not recorded for this finding.
- EPSS: Not recorded
- CISA KEV: Not recorded
- Risk calculation: Impact if the weakness is real; independent of confidence

#### Remediation

- Immediate mitigation: Not recorded
- Permanent fix: Review permission_callback on custom routes
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: Route listed in the site's own REST index
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `bff9158bffe5` http_exchange: listed in /wp-json/ index
  Source: `http://127.0.0.1:46411/wp-json/`  Collected: 2026-12-19T23:51:55Z  SHA-256: `255b65857a0c47078d690c47f5c7d8757591d3466c58f424e99948467ad360c2`
  Detail (sealed/redacted): methods=['POST']

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:54Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:54Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:55Z): Rule WP-REST-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:55Z): Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:55Z): 1 evidence item(s): http_exchange
1. **Classification** (DERIVED, Not recorded): Recorded state INFORMATIONAL. INFORMATIONAL: state unchanged. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

## Technologies

| Product | Version | Status | Confidence |
|---|---|---|---|
| lab | - | unknown | low |
| WordPress | 6.5.0 | inferred | high |

## Application intelligence

Generated from recorded page, resource, form, endpoint, technology, control and test observations. Hyphens do not imply a vulnerability.

### Inventory summary

| Item | Count |
|---|---|
| pages discovered | 4 |
| pages observed | 4 |
| pages not visited | 0 |
| pages blocked | 0 |
| pages failed | 0 |
| resources | 7 |
| third party resources | 0 |
| forms | 0 |
| post forms | 0 |
| endpoints | 6 |
| observed endpoints | 6 |
| documented endpoints | 0 |
| inferred endpoints | 0 |
| technologies | 6 |
| api documents | 0 |
| controls | 9 |
| hypotheses | 0 |
| authorization observations | 0 |
| assumptions | 6 |

### Website sitemap

- `/` [observed] —  (source: target, observed: 2026-12-19T23:51:54Z)
- `/wp-content/plugins/apex-demo-gallery/assets/gallery.css` [observed] —  (source: link, observed: 2026-12-19T23:51:54Z)
- `/wp-content/themes/apex-lab-theme/style.css` [observed] —  (source: link, observed: 2026-12-19T23:51:54Z)
- `/wp-includes/css/dist/block-library/style.min.css` [observed] —  (source: link, observed: 2026-12-19T23:51:54Z)

### Endpoint inventory

| Method | URL | Provenance | Sources | Parameters |
|---|---|---|---|---|
| GET | `http://127.0.0.1:46411/` | observed | crawler | - |
| REST | `http://127.0.0.1:46411/apex-gallery/v1/export` | observed | wordpress-rest | - |
| REST | `http://127.0.0.1:46411/apex-gallery/v1/items` | observed | wordpress-rest | - |
| GET | `http://127.0.0.1:46411/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=2.0.0` | observed | crawler | ver |
| GET | `http://127.0.0.1:46411/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0` | observed | crawler | ver |
| GET | `http://127.0.0.1:46411/wp-includes/css/dist/block-library/style.min.css?ver=6.5.0` | observed | crawler | ver |

### Application architecture graph

33 node(s), 33 edge(s). Edges labelled inferred were derived from references and were not executed.

```mermaid
graph LR
  nmap_aa7c6ef035bec3["127.0.0.1:46411"]
  nmap_2459b6310ae892["/"]
  nmap_78617e7fe19451["/wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_ca807a83c6f4b8["/wp-content/themes/apex-lab-theme/style.css"]
  nmap_ffd6d995b69652["/wp-includes/css/dist/block-library/style.min.css"]
  nmap_1895ab2a4fa586["/wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_fa985359e77fc2["/wp-content/plugins/apex-demo-gallery/assets/gallery.js"]
  nmap_61decca5958318["/wp-content/plugins/stray-plugin/one.js"]
  nmap_0760a7c5be8c7b["/wp-content/themes/apex-lab-theme/style.css"]
  nmap_46a6f1fe0cc4a4["/wp-includes/css/dist/block-library/style.min.css"]
  nmap_f9b8d1498a24aa["/wp-includes/js/wp-embed.min.js"]
  nmap_3a05dd724d8680["/wp-includes/js/wp-util.min.js"]
  nmap_6c02064538dfd0["GET /"]
  nmap_8cca19411a10cd["REST /apex-gallery/v1/export"]
  nmap_e8315ca3d5bd37["REST /apex-gallery/v1/items"]
  nmap_dec5fcd5fe71f8["GET /wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_46722af70cf461["GET /wp-content/themes/apex-lab-theme/style.css"]
  nmap_a1b0aaa26e5a28["GET /wp-includes/css/dist/block-library/style.min.css"]
  nmap_cf651e59b5e177["lab"]
  nmap_3391629a7b8871["WordPress 6.5.0"]
  nmap_623184bdc6d5e9["core: WordPress 6.5.0"]
  nmap_4a6e59a964c4b8["plugin: apex-demo-gallery 2.0.0"]
  nmap_3bcd67fc0d4944["plugin: stray-plugin"]
  nmap_4e88dcfe74dc8e["theme: apex-lab-theme 1.0.0"]
  nmap_b8dda3e3416b37["Content-Security-Policy"]
  nmap_12807956082417["Strict-Transport-Security"]
  nmap_c0ad9c26c5d1bb["X-Frame-Options"]
  nmap_6b6e3e0ffd29d9["X-Content-Type-Options"]
  nmap_6043a38849f294["Referrer-Policy"]
  nmap_12134c9b797214["Permissions-Policy"]
  nmap_d16228487b2710["CSRF token or equivalent protection"]
  nmap_2e4c1100ee12bc["Cookie transport and script-access attributes"]
  nmap_8d3b9fe2100b47["Mixed active/passive content"]
  nmap_aa7c6ef035bec3 -->|contains_page| nmap_2459b6310ae892
  nmap_aa7c6ef035bec3 -->|contains_page| nmap_78617e7fe19451
  nmap_aa7c6ef035bec3 -->|contains_page| nmap_ca807a83c6f4b8
  nmap_aa7c6ef035bec3 -->|contains_page| nmap_ffd6d995b69652
  nmap_2459b6310ae892 -->|navigates_to| nmap_78617e7fe19451
  nmap_2459b6310ae892 -->|navigates_to| nmap_ca807a83c6f4b8
  nmap_2459b6310ae892 -->|navigates_to| nmap_ffd6d995b69652
  nmap_2459b6310ae892 -->|loads_resource| nmap_1895ab2a4fa586
  nmap_2459b6310ae892 -->|loads_resource| nmap_fa985359e77fc2
  nmap_2459b6310ae892 -->|loads_resource| nmap_61decca5958318
  nmap_2459b6310ae892 -->|loads_resource| nmap_0760a7c5be8c7b
  nmap_2459b6310ae892 -->|loads_resource| nmap_46a6f1fe0cc4a4
  nmap_2459b6310ae892 -->|loads_resource| nmap_f9b8d1498a24aa
  nmap_2459b6310ae892 -->|loads_resource| nmap_3a05dd724d8680
  nmap_2459b6310ae892 -->|requests_endpoint| nmap_6c02064538dfd0
  nmap_78617e7fe19451 -->|requests_endpoint| nmap_dec5fcd5fe71f8
  nmap_ca807a83c6f4b8 -->|requests_endpoint| nmap_46722af70cf461
  nmap_ffd6d995b69652 -->|requests_endpoint| nmap_a1b0aaa26e5a28
  nmap_aa7c6ef035bec3 -->|uses_technology| nmap_cf651e59b5e177
  nmap_aa7c6ef035bec3 -->|uses_technology| nmap_3391629a7b8871
  nmap_aa7c6ef035bec3 -->|runs_component| nmap_623184bdc6d5e9
  nmap_aa7c6ef035bec3 -->|runs_component| nmap_4a6e59a964c4b8
  nmap_aa7c6ef035bec3 -->|runs_component| nmap_3bcd67fc0d4944
  nmap_aa7c6ef035bec3 -->|runs_component| nmap_4e88dcfe74dc8e
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_b8dda3e3416b37
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_12807956082417
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_c0ad9c26c5d1bb
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_6b6e3e0ffd29d9
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_6043a38849f294
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_12134c9b797214
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_d16228487b2710
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_2e4c1100ee12bc
  nmap_aa7c6ef035bec3 -->|has_control_observation| nmap_8d3b9fe2100b47
```

### Red Team Intelligence Graph

| Path | Start | Status | Hypotheses |
|---|---|---|---|
| PATH-001 | `http://127.0.0.1:46411/` | observed | - |
| PATH-002 | `http://127.0.0.1:46411/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=2.0.0` | observed | - |
| PATH-003 | `http://127.0.0.1:46411/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0` | observed | - |
| PATH-004 | `http://127.0.0.1:46411/wp-includes/css/dist/block-library/style.min.css?ver=6.5.0` | observed | - |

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
| CSRF token or equivalent protection | not_applicable | yes | no | No POST forms were observed in crawled markup. |
| Cookie transport and script-access attributes | some_attributes_missing | yes | no | Secure/HttpOnly/SameSite presence was read from Set-Cookie attributes. Cookie value secrecy and session behaviour were not tested. Observed gaps: sessionid on http://127.0.0.1:46411/, sessionid on http://127.0.0.1:46411/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=2.0.0, sessionid on http://127.0.0.1:46411/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0, sessionid on http://127.0.0.1:46411/wp-includes/css/dist/block-library/style.min.css?ver=6.5.0. |
| Mixed active/passive content | not_observed | yes | no | HTTP references on HTTPS pages were observed. Browser blocking or execution was not exercised. |

### Research hypotheses (unverified; not findings)

No research hypotheses were generated from the recorded observations. This does not mean the corresponding controls are effective.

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

Registered: 153; selected: 62; decisions: {'context_not_observed': 91, 'needs_operator_input': 7, 'selected': 55}.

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
| web | 31 | 31 | 9 | 5 | 17 | 34.6% |
| wireless_iot | 2 | 2 | 0 | 0 | 2 | 0.0% |
| wordpress | 28 | 28 | 11 | 1 | 16 | 40.7% |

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
- plugin 'stray-plugin' only referenced once; not treated as installed
- Vulnerability intelligence for theme:apex-lab-theme: provider local status not_found; absence of matches is not evidence of safety.
