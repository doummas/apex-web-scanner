# APEX Complete technical security assessment Report

- Target: `http://127.0.0.1:37471`
- Profile: web
- Status: completed
- Scan ID: 96144ef03603
- Scan tool version: 0.11.0
- Generated: 2026-12-19T23:51:47Z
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

Total findings: 19

| State | Count |
|---|---|
| CONFIRMED | 12 |
| POTENTIAL | 6 |
| INFORMATIONAL | 1 |
| RESEARCH_CANDIDATE | 0 |
| RESEARCH_VALIDATED | 0 |

| Severity | Count |
|---|---|
| critical | 0 |
| high | 4 |
| medium | 5 |
| low | 7 |
| info | 3 |

Included in this template: 19 of 19 findings.

## Evidence-based assessment narrative

This narrative is deterministic and derived from persisted scan records. Statements labelled inference require human review and do not change finding state.

- **Observation:** APEX recorded an assessment of http://127.0.0.1:37471 using the web profile with final status completed. (basis: scan.target, scan.profile, scan.status).
- **Observation:** Module execution outcomes were: done 9. (basis: scan.modules).
- **Observation:** Recorded test outcomes were: executed 14, not_applicable 7. A test outcome is a scanner execution result, not a vulnerability conclusion. (basis: scan.test_runs).
- **Observation:** The report selection contains 12 CONFIRMED, 1 INFORMATIONAL, 6 POTENTIAL findings; severity totals are 4 high, 3 info, 7 low, 5 medium. (basis: selected report findings).
- **Inference:** 12 finding(s) satisfy their recorded confirmation policy. Confirmation remains bounded by the rule's documented evidence requirements. (basis: finding.state and finding.report.verification). Human review required.
- **Observation:** 6 potential finding(s) require manual review; they are not presented as confirmed vulnerabilities. (basis: finding.state).
- **Inference:** Highest-priority remediation candidates, based on recorded severity and state, are: APX-8DA8A9AFFC Arbitrary origin reflected with credentials; APX-CEC62BD5DB Sensitive path exposed: /.git/HEAD; APX-1FF203AB42 Possible AWS access key id in client script; APX-C15751F3E8 SQL error message triggered via 'id'. (basis: finding.severity and finding.state). Human review required.
- **Limitation:** Coverage gaps recorded by domain: ai: 4 not run, 0 not applicable; api: 9 not run, 0 not applicable; blockchain: 2 not run, 0 not applicable; cicd: 1 not run, 0 not applicable; cloud: 5 not run, 0 not applicable; container: 5 not run, 0 not applicable; database: 6 not run, 0 not applicable; desktop: 3 not run, 0 not applicable. (basis: scan.coverage.domains).
- **Observation:** Coverage records 14 executed tests of 153 implemented tests, with 132 recorded as not run. (basis: scan.coverage.totals).

## Findings

### [CONFIRMED] Arbitrary origin reflected with credentials

- Rule: WEB-CORS-001  Severity: high  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/`
- CWE: CWE-942  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: 2/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true
- Verification: two independent observations agree
- Explanation: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Remediation: Use a strict origin allowlist; never reflect arbitrary origins with credentials
- Limitations: -

  - Evidence (http_exchange): Origin https://apex-probe-a.invalid reflected with credentials [http://127.0.0.1:37471] sha256=379c4cefc3d2
  - Evidence (http_exchange): Origin https://apex-probe-b.invalid reflected with credentials [http://127.0.0.1:37471] sha256=7d1912d82c9a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /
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

- Module: web
- Detection method: Send two distinct unrelated Origin values; flag reflection with Access-Control-Allow-Credentials: true
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Test conditions: Send two distinct unrelated Origin values; flag reflection with Access-Control-Allow-Credentials: true

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Requires reflection of two different arbitrary origins plus credentials=true; wildcard without credentials is informational only
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: two independent observations agree

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Send two distinct unrelated Origin values; flag reflection with Access-Control-Allow-Credentials: true. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: 2/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: high
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Use a strict origin allowlist; never reflect arbitrary origins with credentials
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `c6212cbc3ab1` http_exchange: Origin https://apex-probe-a.invalid reflected with credentials
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:45Z  SHA-256: `379c4cefc3d2730629b41105258d490e88109b28ffbc2bb7e93d14548f99b374`
  Detail (sealed/redacted): ACAO: https://apex-probe-a.invalid
ACAC: true
- `c0a7220f6a4b` http_exchange: Origin https://apex-probe-b.invalid reflected with credentials
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:45Z  SHA-256: `7d1912d82c9aba5100149daf4ade205b8af3c1e255a1c43fd0310792359c0d3f`
  Detail (sealed/redacted): ACAO: https://apex-probe-b.invalid
ACAC: true

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-CORS-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): 2/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 2 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Sensitive path exposed: /.git/HEAD

- Rule: WEB-EXPOSE-001  Severity: high  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/.git/HEAD`
- CWE: CWE-538, CWE-200  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: /.git/HEAD responds 200 with non-error content type text/plain
- Verification: two independent observations agree
- Explanation: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Remediation: Remove the file from the web root and block via server config
- Limitations: Existence is established from metadata, not content; verify manually

  - Evidence (http_exchange): HEAD /.git/HEAD -> 200 (text/plain, length 21) [http://127.0.0.1:37471/.git/HEAD] sha256=2b5b0ea15263
  - Evidence (http_exchange): 1-byte range request -> 200 [http://127.0.0.1:37471/.git/HEAD] sha256=757ab2c3f162

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /.git/HEAD
- HTTP method: HEAD
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: web
- Detection method: HEAD (metadata only) for a short fixed list; compare with random-path soft-404 baseline; content-type and length sanity
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/.git/HEAD
- Detection rationale: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Test conditions: HEAD (metadata only) for a short fixed list; compare with random-path soft-404 baseline; content-type and length sanity

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Soft-404 baseline; HTML responses for non-HTML artefacts are rejected
- Known limitations: Existence is established from metadata, not content; verify manually
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: two independent observations agree

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /.git/HEAD
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /.git/HEAD
- HTTP method: HEAD
- Parameter: Not recorded
- Safe reproduction procedure: HEAD (metadata only) for a short fixed list; compare with random-path soft-404 baseline; content-type and length sanity. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: /.git/HEAD responds 200 with non-error content type text/plain
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Existence is established from metadata, not content; verify manually
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: INFERRED
- Assessment: A response or resource exposes information beyond the intended audience.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: high
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Remove the file from the web root and block via server config
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `2152df422406` http_exchange: HEAD /.git/HEAD -> 200 (text/plain, length 21)
  Source: `http://127.0.0.1:37471/.git/HEAD`  Collected: 2026-12-19T23:51:45Z  SHA-256: `2b5b0ea15263afd7cb9c5e42e1b287d8b937c7f31963571f13a31e6b5e27a452`
  Detail (sealed/redacted): HTTP 200
content-type: text/plain
- `afa46fc130db` http_exchange: 1-byte range request -> 200
  Source: `http://127.0.0.1:37471/.git/HEAD`  Collected: 2026-12-19T23:51:45Z  SHA-256: `757ab2c3f162c2a8a068a18e88be28bb39281e1cbfea66e8e58d69e6b7766421`
  Detail (sealed/redacted): HTTP 200 length-limited probe; body not retained

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-EXPOSE-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): /.git/HEAD responds 200 with non-error content type text/plain
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 2 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Cookie 'sessionid': missing HttpOnly, missing SameSite

- Rule: WEB-COOKIE-001  Severity: medium  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `sessionid`
- CWE: CWE-614, CWE-1004, CWE-1275  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: Set-Cookie for sessionid missing HttpOnly, missing SameSite
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Set Secure; HttpOnly; SameSite=Lax/Strict on session cookies
- Limitations: Judging whether a cookie is a session cookie is name-heuristic

  - Evidence (http_exchange): Set-Cookie header [http://127.0.0.1:37471] sha256=d1d5c12f713a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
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

- Module: web
- Detection method: Parse Set-Cookie for Secure (https), HttpOnly, SameSite
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Parse Set-Cookie for Secure (https), HttpOnly, SameSite

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HttpOnly only flagged for cookies whose name suggests a session/auth token
- Known limitations: Judging whether a cookie is a session cookie is name-heuristic
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: sessionid
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: sessionid
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Parse Set-Cookie for Secure (https), HttpOnly, SameSite. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Set-Cookie for sessionid missing HttpOnly, missing SameSite
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Judging whether a cookie is a session cookie is name-heuristic
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: medium
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Set Secure; HttpOnly; SameSite=Lax/Strict on session cookies
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `0d92fa93a039` http_exchange: Set-Cookie header
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `d1d5c12f713a5ab5bcff08ab5bd029fc105ffb68b6c5131b8115ecdd952321c4`
  Detail (sealed/redacted): sessionid=lab123; Path=/

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-COOKIE-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): Set-Cookie for sessionid missing HttpOnly, missing SameSite
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Open redirect via 'url'

- Rule: WEB-REDIR-001  Severity: medium  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/redir?url`
- CWE: CWE-601  CVE: -
- First seen: 2026-12-19T23:51:47Z  Last observed: 2026-12-19T23:51:47Z
- Observation: Server redirects to an arbitrary external URL supplied in the parameter
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Allowlist redirect targets
- Limitations: -

  - Evidence (http_exchange): HTTP 302 Location echoes canary [http://127.0.0.1:37471/redir?url=https%3A%2F%2Fapex-redirect-canary.invalid%2F] sha256=55330d724799

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /redir?url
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

- Module: web
- Detection method: Supply a reserved .invalid URL in redirect-style parameters; flag Location echo (redirect is not followed)
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:47Z
- Execution status: executed at 2026-12-19T23:51:47Z
- Evidence source: http://127.0.0.1:37471/redir?url=https%3A%2F%2Fapex-redirect-canary.invalid%2F
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Supply a reserved .invalid URL in redirect-style parameters; flag Location echo (redirect is not followed)

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Must be a 3xx with exact Location match
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /redir?url
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /redir?url
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Supply a reserved .invalid URL in redirect-style parameters; flag Location echo (redirect is not followed). Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Server redirects to an arbitrary external URL supplied in the parameter
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: medium
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Allowlist redirect targets
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `78842d996f6f` http_exchange: HTTP 302 Location echoes canary
  Source: `http://127.0.0.1:37471/redir?url=https%3A%2F%2Fapex-redirect-canary.invalid%2F`  Collected: 2026-12-19T23:51:47Z  SHA-256: `55330d724799a870190fa1ece02f47d7041611bd4a9de1afe858b3313a11b81f`
  Detail (sealed/redacted): Location: https://apex-redirect-canary.invalid/

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:47Z): Rule WEB-REDIR-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:47Z): Server redirects to an arbitrary external URL supplied in the parameter
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:47Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] OpenAPI specification publicly accessible

- Rule: API-DOC-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/openapi.json`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: 4 operations documented; 3 declare no security requirement
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Restrict docs to authenticated users if the API is not public
- Limitations: -

  - Evidence (http_exchange): GET /openapi.json returned a valid OpenAPI document [http://127.0.0.1:37471/openapi.json] sha256=9f75afc928a2

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /openapi.json
- HTTP method: GET
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: api
- Detection method: Fetch well-known OpenAPI/Swagger paths and parse
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/openapi.json
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Fetch well-known OpenAPI/Swagger paths and parse

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: A document must parse as OpenAPI/Swagger JSON or YAML with a paths object; HTML soft-404 pages do not qualify.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /openapi.json
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /openapi.json
- HTTP method: GET
- Parameter: Not recorded
- Safe reproduction procedure: Fetch well-known OpenAPI/Swagger paths and parse. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: 4 operations documented; 3 declare no security requirement
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: INFERRED
- Assessment: A response or resource exposes information beyond the intended audience.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Restrict docs to authenticated users if the API is not public
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `fe21d9925a08` http_exchange: GET /openapi.json returned a valid OpenAPI document
  Source: `http://127.0.0.1:37471/openapi.json`  Collected: 2026-12-19T23:51:45Z  SHA-256: `9f75afc928a277c822003041ca9be16f8e7e1282b5b50ee8944a378604bd2122`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule API-DOC-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): 4 operations documented; 3 declare no security requirement
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] GraphQL introspection enabled

- Rule: API-GQL-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/graphql`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: Introspection query succeeded without authentication
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Disable introspection in production
- Limitations: -

  - Evidence (http_exchange): __schema query returned schema data [http://127.0.0.1:37471/graphql] sha256=ba7cf2e03eea

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /graphql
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

- Module: api
- Detection method: POST minimal __typename and introspection query to discovered /graphql
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/graphql
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: POST minimal __typename and introspection query to discovered /graphql

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Requires a GraphQL-shaped data.__schema answer to a fixed introspection query; error pages do not qualify.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /graphql
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /graphql
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: POST minimal __typename and introspection query to discovered /graphql. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Introspection query succeeded without authentication
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: INFERRED
- Assessment: A response or resource exposes information beyond the intended audience.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Disable introspection in production
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `901e45684679` http_exchange: __schema query returned schema data
  Source: `http://127.0.0.1:37471/graphql`  Collected: 2026-12-19T23:51:45Z  SHA-256: `ba7cf2e03eea0242ecb1e90ace0505d0d6e91869705da385ef43e2c4482d299b`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule API-GQL-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): Introspection query succeeded without authentication
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Missing Clickjacking protection

- Rule: WEB-HDR-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `Clickjacking protection`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: Neither X-Frame-Options nor CSP frame-ancestors present
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): Neither X-Frame-Options nor CSP frame-ancestors present [http://127.0.0.1:37471] sha256=b4bb50cc8d53

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: Not recorded
- HTTP method: OPTIONS
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: web
- Detection method: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HSTS only expected over HTTPS; frame-ancestors counts as clickjacking protection
- Known limitations: Headers set only on some routes may be missed
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: Clickjacking protection
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: Clickjacking protection
- HTTP method: OPTIONS
- Parameter: Not recorded
- Safe reproduction procedure: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Neither X-Frame-Options nor CSP frame-ancestors present
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Headers set only on some routes may be missed
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Add the missing headers at the application or reverse proxy
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `fc48643e97f5` http_exchange: Neither X-Frame-Options nor CSP frame-ancestors present
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `b4bb50cc8d53d1f5582976b92417e8e27adacd2ec743209aa90952a917075647`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): Neither X-Frame-Options nor CSP frame-ancestors present
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Missing Content-Security-Policy

- Rule: WEB-HDR-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `Content-Security-Policy`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: No Content-Security-Policy header
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): No Content-Security-Policy header [http://127.0.0.1:37471] sha256=8f6f01a10573

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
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

- Module: web
- Detection method: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HSTS only expected over HTTPS; frame-ancestors counts as clickjacking protection
- Known limitations: Headers set only on some routes may be missed
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: Content-Security-Policy
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: Content-Security-Policy
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: No Content-Security-Policy header
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Headers set only on some routes may be missed
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Add the missing headers at the application or reverse proxy
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `566463b7ea57` http_exchange: No Content-Security-Policy header
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `8f6f01a10573414fbf24d8603706606aa9e2938b7b27a6ab7ed14336bd8387b5`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): No Content-Security-Policy header
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Missing X-Content-Type-Options

- Rule: WEB-HDR-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `X-Content-Type-Options`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: X-Content-Type-Options: nosniff is missing
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): X-Content-Type-Options: nosniff is missing [http://127.0.0.1:37471] sha256=d6e93db080bf

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: Not recorded
- HTTP method: OPTIONS
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: web
- Detection method: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HSTS only expected over HTTPS; frame-ancestors counts as clickjacking protection
- Known limitations: Headers set only on some routes may be missed
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: X-Content-Type-Options
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: X-Content-Type-Options
- HTTP method: OPTIONS
- Parameter: Not recorded
- Safe reproduction procedure: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: X-Content-Type-Options: nosniff is missing
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Headers set only on some routes may be missed
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Add the missing headers at the application or reverse proxy
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `f5eebe956ea6` http_exchange: X-Content-Type-Options: nosniff is missing
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `d6e93db080bf2c505910005bd5772a340a75f737b365e0af41e08b98833615bf`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): X-Content-Type-Options: nosniff is missing
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Source map publicly accessible

- Rule: WEB-JS-003  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `/app.js.map`
- CWE: CWE-540  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: sourceMappingURL resolves with HTTP 200
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Do not deploy .map files publicly
- Limitations: -

  - Evidence (http_exchange): HEAD http://127.0.0.1:37471/app.js.map -> 200 [http://127.0.0.1:37471/app.js.map] sha256=f0db17488246

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /app.js.map
- HTTP method: HEAD
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: web
- Detection method: sourceMappingURL reference resolves with HEAD 200
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/app.js.map
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: sourceMappingURL reference resolves with HEAD 200

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Source map is fetched and parsed as JSON before being reported; soft-404 HTML is rejected.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /app.js.map
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /app.js.map
- HTTP method: HEAD
- Parameter: Not recorded
- Safe reproduction procedure: sourceMappingURL reference resolves with HEAD 200. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: sourceMappingURL resolves with HTTP 200
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Do not deploy .map files publicly
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `17b7565668c3` http_exchange: HEAD http://127.0.0.1:37471/app.js.map -> 200
  Source: `http://127.0.0.1:37471/app.js.map`  Collected: 2026-12-19T23:51:45Z  SHA-256: `f0db17488246a3f3a54c467376802ff268b4df09e90fd03d7c48bfddc5ca3853`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-JS-003 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): sourceMappingURL resolves with HTTP 200
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Version disclosed in server

- Rule: WEB-INFO-001  Severity: info  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `server`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: server: Apache/2.4.49 (Unix) PHP/7.4.3
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Suppress version banners
- Limitations: Disclosure is low risk by itself

  - Evidence (http_exchange): server header contains a version [http://127.0.0.1:37471] sha256=40fc8c8769b2

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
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

- Module: web
- Detection method: Server/X-Powered-By headers containing versions
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Server/X-Powered-By headers containing versions

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Only version-bearing banners are flagged; the header text is reported as evidence, never combined into an unverified vulnerability claim.
- Known limitations: Disclosure is low risk by itself
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: server
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: server
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Server/X-Powered-By headers containing versions. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: server: Apache/2.4.49 (Unix) PHP/7.4.3
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Disclosure is low risk by itself
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: INFERRED
- Assessment: A response or resource exposes information beyond the intended audience.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: info
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Suppress version banners
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `6e703969aa15` http_exchange: server header contains a version
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `40fc8c8769b24352ed28f730097a79765a6b174d9bd55d95bda5f728f48e7c5b`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-INFO-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): server: Apache/2.4.49 (Unix) PHP/7.4.3
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [CONFIRMED] Version disclosed in x-powered-by

- Rule: WEB-INFO-001  Severity: info  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `x-powered-by`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: x-powered-by: PHP/7.4.3
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Suppress version banners
- Limitations: Disclosure is low risk by itself

  - Evidence (http_exchange): x-powered-by header contains a version [http://127.0.0.1:37471] sha256=3d227d6fd07b

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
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

- Module: web
- Detection method: Server/X-Powered-By headers containing versions
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: Server/X-Powered-By headers containing versions

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Only version-bearing banners are flagged; the header text is reported as evidence, never combined into an unverified vulnerability claim.
- Known limitations: Disclosure is low risk by itself
- Exploitation established: no

  - 2026-12-19T23:51:47Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: x-powered-by
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: x-powered-by
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Server/X-Powered-By headers containing versions. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: x-powered-by: PHP/7.4.3
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Disclosure is low risk by itself
- Additional evidence required: None recorded as required


#### Root-cause assessment

- Status: INFERRED
- Assessment: A response or resource exposes information beyond the intended audience.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: info
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Suppress version banners
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `f7204d2deed7` http_exchange: x-powered-by header contains a version
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `3d227d6fd07b9e83b1659a39c3cd8d66969aa38903b590b71e05ee26b9fb4d06`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-INFO-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): x-powered-by: PHP/7.4.3
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
1. **Classification** (VERIFIED, Not recorded): Recorded state CONFIRMED. CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: VERIFIED
- evidence: OBSERVED

### [POTENTIAL] Possible AWS access key id in client script

- Rule: WEB-JS-002  Severity: high  Confidence: medium
- Asset: `http://127.0.0.1:37471`  Component: `/app.js:3`
- CWE: CWE-798, CWE-540  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: Secret-like pattern matched. Value redacted and not used or validated.
- Verification: heuristic indicator; requires manual or lab verification
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 1.
- Remediation: Rotate and remove secret
- Limitations: Pattern match; may be a public identifier

  - Evidence (source_snippet): AWS access key id pattern at line 3 [http://127.0.0.1:37471/app.js:3] sha256=5d1cfb08c8e0

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /app.js:3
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

- Module: web
- Detection method: Regex for private-key blocks, AWS key ids, bearer tokens; values are redacted and never used
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/app.js:3
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 1.
- Test conditions: Regex for private-key blocks, AWS key ids, bearer tokens; values are redacted and never used

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Format-match only (e.g. AKIA key id pattern); value redacted, never used against any service; always POTENTIAL.
- Known limitations: Pattern match; may be a public identifier
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /app.js:3
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /app.js:3
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Regex for private-key blocks, AWS key ids, bearer tokens; values are redacted and never used. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Secret-like pattern matched. Value redacted and not used or validated.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Pattern match; may be a public identifier
- Additional evidence required: heuristic indicator; requires manual or lab verification


#### Root-cause assessment

- Status: INFERRED
- Assessment: A credential or key is embedded in the delivered artifact.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: high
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
- Permanent fix: Rotate and remove secret
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: heuristic indicator; requires manual or lab verification
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `db7e1838a64d` source_snippet: AWS access key id pattern at line 3
  Source: `http://127.0.0.1:37471/app.js:3`  Collected: 2026-12-19T23:51:45Z  SHA-256: `5d1cfb08c8e0e0e9c9d222baa317a06c79c0d57dbced0a1c53390af70ada82f9`
  Detail (sealed/redacted): [value redacted]

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-JS-002 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): Secret-like pattern matched. Value redacted and not used or validated.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): source_snippet
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] SQL error message triggered via 'id'

- Rule: WEB-SQLI-001  Severity: high  Confidence: medium
- Asset: `http://127.0.0.1:37471`  Component: `/item?id`
- CWE: CWE-89  CVE: -
- First seen: 2026-12-19T23:51:46Z  Last observed: 2026-12-19T23:51:46Z
- Observation: A trailing single quote produced a database error signature on two repeated probes; the baseline and a benign control did not. This is an error-based injection signal, not proof that data can be extracted.
- Verification: heuristic indicator; requires manual or lab verification
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 3.
- Remediation: Use parameterized queries
- Limitations: Repeated identical probes are reproducibility checks, not independent evidence sources.

  - Evidence (http_exchange): Baseline response contains no SQL error signature [http://127.0.0.1:37471/item?id=1] sha256=82abf349553f
  - Evidence (http_exchange): Benign control value contains no SQL error signature [http://127.0.0.1:37471/item?id=1apexcontrol] sha256=9c7a3757329b
  - Evidence (http_exchange): error signature on repeated quote probe 1: You have an error in your SQL syntax [http://127.0.0.1:37471/item?id=1'] sha256=d79095933cd9
  - Evidence (http_exchange): error signature on repeated quote probe 2: You have an error in your SQL syntax [http://127.0.0.1:37471/item?id=1'] sha256=424966f42f5e

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /item?id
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

- Module: web
- Detection method: Append a single quote to a parameter; flag DB error signatures that are absent from the baseline
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:47Z
- Execution status: executed at 2026-12-19T23:51:47Z
- Evidence source: http://127.0.0.1:37471/item?id=1; http://127.0.0.1:37471/item?id=1'; http://127.0.0.1:37471/item?id=1apexcontrol
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 3.
- Test conditions: Append a single quote to a parameter; flag DB error signatures that are absent from the baseline

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 3
- Independent corroboration: 3 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Baseline comparison; signature must be new
- Known limitations: Repeated identical probes are reproducibility checks, not independent evidence sources.
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /item?id
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /item?id
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Append a single quote to a parameter; flag DB error signatures that are absent from the baseline. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: A trailing single quote produced a database error signature on two repeated probes; the baseline and a benign control did not. This is an error-based injection signal, not proof that data can be extracted.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Repeated identical probes are reproducibility checks, not independent evidence sources.
- Additional evidence required: heuristic indicator; requires manual or lab verification


#### Root-cause assessment

- Status: INFERRED
- Assessment: Untrusted input reaches a SQL statement without effective parameterization.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: high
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
- Permanent fix: Use parameterized queries
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: heuristic indicator; requires manual or lab verification
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `ad39178b0815` http_exchange: Baseline response contains no SQL error signature
  Source: `http://127.0.0.1:37471/item?id=1`  Collected: 2026-12-19T23:51:46Z  SHA-256: `82abf349553f0212588d2611a91d7974c1a56541b249d67acf4cf7396c517a22`
  Detail (sealed/redacted): stable=True similarity=1.00; HTTP 200
- `e1833b09d3ef` http_exchange: Benign control value contains no SQL error signature
  Source: `http://127.0.0.1:37471/item?id=1apexcontrol`  Collected: 2026-12-19T23:51:46Z  SHA-256: `9c7a3757329b376664ce41ad57ec50629306577369bef4c261ecaa2728a7a1c9`
  Detail (sealed/redacted): control value appended without SQL metacharacters; HTTP 200
- `aea2dc2ecfd3` http_exchange: error signature on repeated quote probe 1: You have an error in your SQL syntax
  Source: `http://127.0.0.1:37471/item?id=1'`  Collected: 2026-12-19T23:51:46Z  SHA-256: `d79095933cd9053e079402c1987350a42e1c7df41eec9ef670b85ce3370369ea`
  Detail (sealed/redacted): HTTP 500; identical probe repeated to check reproducibility
- `7324d4b2ef27` http_exchange: error signature on repeated quote probe 2: You have an error in your SQL syntax
  Source: `http://127.0.0.1:37471/item?id=1'`  Collected: 2026-12-19T23:51:46Z  SHA-256: `424966f42f5eefdcfad5a41649a129bd0e52b80069ae7cd4180c72fa1d4277d3`
  Detail (sealed/redacted): HTTP 500; identical probe repeated to check reproducibility

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:47Z): Rule WEB-SQLI-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:46Z): A trailing single quote produced a database error signature on two repeated probes; the baseline and a benign control did not. This is an error-based injection signal, not proof that data can be extracted.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:46Z): 4 evidence item(s): http_exchange
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 3.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] DOM sink .innerHTML = near URL-derived source

- Rule: WEB-JS-001  Severity: medium  Confidence: low
- Asset: `http://127.0.0.1:37471`  Component: `/app.js:2`
- CWE: CWE-79  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: A dangerous sink appears near a browser-controlled source. Hypothesis only: data flow not proven.
- Verification: heuristic indicator; requires manual or lab verification
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 1.
- Remediation: Use textContent / safe sinks; sanitize
- Limitations: Pattern hypothesis only

  - Evidence (source_snippet): .innerHTML = location.hash [http://127.0.0.1:37471/app.js:2] sha256=e0359b4694ba

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /app.js:2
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

- Module: web
- Detection method: Static scan of same-origin JS for innerHTML/document.write/eval fed by location/URL sources
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471/app.js:2
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 1.
- Test conditions: Static scan of same-origin JS for innerHTML/document.write/eval fed by location/URL sources

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: low — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Sink-near-source heuristic on fetched scripts; always POTENTIAL because data flow is not proven and no browser executes the code.
- Known limitations: Pattern hypothesis only
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /app.js:2
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /app.js:2
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Static scan of same-origin JS for innerHTML/document.write/eval fed by location/URL sources. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: A dangerous sink appears near a browser-controlled source. Hypothesis only: data flow not proven.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Pattern hypothesis only
- Additional evidence required: heuristic indicator; requires manual or lab verification


#### Root-cause assessment

- Status: INFERRED
- Assessment: Untrusted input reaches an HTML response without context-appropriate encoding.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: medium
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: low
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
- Permanent fix: Use textContent / safe sinks; sanitize
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: heuristic indicator; requires manual or lab verification
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `77b36ac54d4b` source_snippet: .innerHTML = location.hash
  Source: `http://127.0.0.1:37471/app.js:2`  Collected: 2026-12-19T23:51:45Z  SHA-256: `e0359b4694ba40f9871f1932cd8c6e1d7f074f0f6147db89db213b6e8ec69a5e`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-JS-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): A dangerous sink appears near a browser-controlled source. Hypothesis only: data flow not proven.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): source_snippet
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] Unencoded reflection of parameter 'name'

- Rule: WEB-XSS-001  Severity: medium  Confidence: medium
- Asset: `http://127.0.0.1:37471`  Component: `/greet?name`
- CWE: CWE-79, CWE-80  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
- Verification: two independent observations agree
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 2.
- Remediation: Context-aware output encoding; CSP as defence in depth
- Limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.

  - Evidence (http_exchange): canary <apxcd599b49> reflected unencoded [http://127.0.0.1:37471/greet?name=apxcd599b49"'<apxcd599b49>] sha256=b297fda90f0c
  - Evidence (http_exchange): canary <apx8d4b5afe> reflected unencoded [http://127.0.0.1:37471/greet?name=apx8d4b5afe"'<apx8d4b5afe>] sha256=3be670e2e0f2

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /greet?name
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

- Module: web
- Detection method: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:46Z
- Execution status: executed at 2026-12-19T23:51:46Z
- Evidence source: http://127.0.0.1:37471/greet?name=apx8d4b5afe"'<apx8d4b5afe>; http://127.0.0.1:37471/greet?name=apxcd599b49"'<apxcd599b49>
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 2.
- Test conditions: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HTML-encoded reflection and non-HTML content types are ignored
- Known limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /greet?name
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /greet?name
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.
- Additional evidence required: two independent observations agree


#### Root-cause assessment

- Status: INFERRED
- Assessment: Untrusted input reaches an HTML response without context-appropriate encoding.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: medium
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
- Permanent fix: Context-aware output encoding; CSP as defence in depth
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `070f9a3adf89` http_exchange: canary <apxcd599b49> reflected unencoded
  Source: `http://127.0.0.1:37471/greet?name=apxcd599b49"'<apxcd599b49>`  Collected: 2026-12-19T23:51:45Z  SHA-256: `b297fda90f0c4187a964656172b38957cf530c3099500b4f6fa40ec03dbba67e`
  Detail (sealed/redacted): param=name
HTTP 200
context: <html><body>Hello apxcd599b49"'<apxcd599b49></body></html>
- `5d21faeaf26d` http_exchange: canary <apx8d4b5afe> reflected unencoded
  Source: `http://127.0.0.1:37471/greet?name=apx8d4b5afe"'<apx8d4b5afe>`  Collected: 2026-12-19T23:51:45Z  SHA-256: `3be670e2e0f22ee9c0fd40446337a7e230bbe71aebce7c61c74639f22d7d889f`
  Detail (sealed/redacted): param=name
HTTP 200
context: <html><body>Hello apx8d4b5afe"'<apx8d4b5afe></body></html>

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:46Z): Rule WEB-XSS-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 2 evidence item(s): http_exchange
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 2.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] Unencoded reflection of parameter 'q'

- Rule: WEB-XSS-001  Severity: medium  Confidence: medium
- Asset: `http://127.0.0.1:37471`  Component: `/search?q`
- CWE: CWE-79, CWE-80  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
- Verification: two independent observations agree
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 2.
- Remediation: Context-aware output encoding; CSP as defence in depth
- Limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.

  - Evidence (http_exchange): canary <apx3135fe88> reflected unencoded [http://127.0.0.1:37471/search?q=apx3135fe88"'<apx3135fe88>] sha256=bfb31cb81348
  - Evidence (http_exchange): canary <apxbb7b4cf9> reflected unencoded [http://127.0.0.1:37471/search?q=apxbb7b4cf9"'<apxbb7b4cf9>] sha256=598c7d3db0c8

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: /search?q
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

- Module: web
- Detection method: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:46Z
- Execution status: executed at 2026-12-19T23:51:46Z
- Evidence source: http://127.0.0.1:37471/search?q=apx3135fe88"'<apx3135fe88>; http://127.0.0.1:37471/search?q=apxbb7b4cf9"'<apxbb7b4cf9>
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 2.
- Test conditions: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HTML-encoded reflection and non-HTML content types are ignored
- Known limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: /search?q
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /search?q
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Send benign alphanumeric canaries with HTML metacharacters; flag unencoded reflection in text/html. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Reflection alone does not prove executable XSS; browser context and CSP were not evaluated here.
- Additional evidence required: two independent observations agree


#### Root-cause assessment

- Status: INFERRED
- Assessment: Untrusted input reaches an HTML response without context-appropriate encoding.
- Note: Inferred from the recorded weakness class and observation; not independently established as the implementation root cause.

#### Impact and risk

- Severity: medium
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
- Permanent fix: Context-aware output encoding; CSP as defence in depth
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `50fac44af3fd` http_exchange: canary <apx3135fe88> reflected unencoded
  Source: `http://127.0.0.1:37471/search?q=apx3135fe88"'<apx3135fe88>`  Collected: 2026-12-19T23:51:45Z  SHA-256: `bfb31cb81348dd5b50fcf182731abd5943b8d3e26ff57b06bc50bcec5843334e`
  Detail (sealed/redacted): param=q
HTTP 200
context: <html><body>Results for apx3135fe88"'<apx3135fe88></body></html>
- `bdde6dbc715f` http_exchange: canary <apxbb7b4cf9> reflected unencoded
  Source: `http://127.0.0.1:37471/search?q=apxbb7b4cf9"'<apxbb7b4cf9>`  Collected: 2026-12-19T23:51:45Z  SHA-256: `598c7d3db0c89880f091c21806f193e66903029404f7748ca49f21088445858a`
  Detail (sealed/redacted): param=q
HTTP 200
context: <html><body>Results for apxbb7b4cf9"'<apxbb7b4cf9></body></html>

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:46Z): Rule WEB-XSS-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): HTML metacharacters from the request are reflected without encoding in a text/html response. This demonstrates HTML injection potential; no browser execution was performed, so script execution is not confirmed.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 2 evidence item(s): http_exchange
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 2.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: INFERRED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] Methods advertised: TRACE, PUT, DELETE

- Rule: WEB-METH-001  Severity: low  Confidence: low
- Asset: `http://127.0.0.1:37471`  Component: `TRACE,PUT,DELETE`
- CWE: CWE-749  CVE: -
- First seen: 2026-12-19T23:51:45Z  Last observed: 2026-12-19T23:51:45Z
- Observation: Allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE
- Verification: heuristic indicator; requires manual or lab verification
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 1.
- Remediation: Disable unneeded methods
- Limitations: Allow header may differ from actual enforcement; we do not send state-changing methods

  - Evidence (http_exchange): OPTIONS response [http://127.0.0.1:37471] sha256=0cc0a68e40f1

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
- Endpoint: Not recorded
- HTTP method: OPTIONS
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: Not recorded
- Theme: Not recorded
- Component version: Not recorded
- Affected software version: Not recorded

#### Detection

- Module: web
- Detection method: OPTIONS and read Allow header for TRACE/PUT/DELETE/CONNECT
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:45Z
- Execution status: executed at 2026-12-19T23:51:45Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 1.
- Test conditions: OPTIONS and read Allow header for TRACE/PUT/DELETE/CONNECT

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: low — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: OPTIONS/Allow advertises capability only; findings stay POTENTIAL because the server may still reject the method. Dangerous methods are never invoked.
- Known limitations: Allow header may differ from actual enforcement; we do not send state-changing methods
- Exploitation established: no

  - 2026-12-19T23:51:47Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: TRACE,PUT,DELETE
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: TRACE,PUT,DELETE
- HTTP method: OPTIONS
- Parameter: Not recorded
- Safe reproduction procedure: OPTIONS and read Allow header for TRACE/PUT/DELETE/CONNECT. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Allow header may differ from actual enforcement; we do not send state-changing methods
- Additional evidence required: heuristic indicator; requires manual or lab verification


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: low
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
- Permanent fix: Disable unneeded methods
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: heuristic indicator; requires manual or lab verification
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `67f942a720e6` http_exchange: OPTIONS response
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:45Z  SHA-256: `0cc0a68e40f185deeb61adf488d4a2a2ad9a797c8d31652f252eec8c2947524d`
  Detail (sealed/redacted): HTTP 204 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:45 GMT
content-type: text/html; charset=utf-8
content-length: 0
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/
allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:45Z): Rule WEB-METH-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:45Z): Allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:45Z): 1 evidence item(s): http_exchange
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 1.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [INFORMATIONAL] Missing Referrer-Policy

- Rule: WEB-HDR-001  Severity: info  Confidence: high
- Asset: `http://127.0.0.1:37471`  Component: `Referrer-Policy`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:44Z  Last observed: 2026-12-19T23:51:44Z
- Observation: Referrer-Policy header missing
- Verification: directly observable in a single response and repeatable
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): Referrer-Policy header missing [http://127.0.0.1:37471] sha256=d98ef5b7480f

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:37471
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

- Module: web
- Detection method: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy
- Assessment mode: SAFE_ACTIVE
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:44Z
- Execution status: executed at 2026-12-19T23:51:44Z
- Evidence source: http://127.0.0.1:37471
- Detection rationale: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Test conditions: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy

#### Verification

- Status: Informational observation; no vulnerability claim
- Reproduction: not_applicable
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: HSTS only expected over HTTPS; frame-ancestors counts as clickjacking protection
- Known limitations: Headers set only on some routes may be missed
- Exploitation established: no

  - 2026-12-19T23:51:47Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:37471; web profile
- Target component: Referrer-Policy
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: Referrer-Policy
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Inspect CSP, HSTS (HTTPS only), X-Content-Type-Options, clickjacking protection, Referrer-Policy. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Referrer-Policy header missing
- Verification outcome: Informational observation; no vulnerability claim
- Reproducibility limitations: Headers set only on some routes may be missed
- Additional evidence required: directly observable in a single response and repeatable


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: info
- Severity rationale: Impact if the weakness is real; independent of confidence
- Confidence: high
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
- Permanent fix: Add the missing headers at the application or reverse proxy
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: directly observable in a single response and repeatable
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `fe67e4ffd90b` http_exchange: Referrer-Policy header missing
  Source: `http://127.0.0.1:37471`  Collected: 2026-12-19T23:51:44Z  SHA-256: `d98ef5b7480f07df5f903dc56559968fd8a345b70f5986682a1975ec4ee0096f`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:37471
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:44 GMT
content-type: text/html; charset=utf-8
content-length: 641
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:44Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:44Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:44Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:44Z): Referrer-Policy header missing
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:44Z): 1 evidence item(s): http_exchange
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
| Apache HTTP Server | 2.4.49 | inferred | low |
| PHP | 7.4.3 | exact | medium |

## Application intelligence

Generated from recorded page, resource, form, endpoint, technology, control and test observations. Hyphens do not imply a vulnerability.

### Inventory summary

| Item | Count |
|---|---|
| pages discovered | 16 |
| pages observed | 16 |
| pages not visited | 0 |
| pages blocked | 0 |
| pages failed | 0 |
| resources | 1 |
| third party resources | 0 |
| forms | 4 |
| post forms | 2 |
| endpoints | 24 |
| observed endpoints | 19 |
| documented endpoints | 4 |
| inferred endpoints | 1 |
| technologies | 2 |
| api documents | 1 |
| controls | 9 |
| hypotheses | 5 |
| authorization observations | 0 |
| assumptions | 5 |

### Website sitemap

- `/` [observed] — — Lab (source: target, observed: 2026-12-19T23:51:45Z)
- `/comments` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/dom` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/fetch` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/file` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/greet` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/item` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/lookup` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/merge` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/ping` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/profile` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/redir` [observed] — — Lab (source: link, observed: 2026-12-19T23:51:45Z)
- `/reset` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/reset` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/search` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)
- `/upload` [observed] —  (source: link, observed: 2026-12-19T23:51:45Z)

### Endpoint inventory

| Method | URL | Provenance | Sources | Parameters |
|---|---|---|---|---|
| POST | `http://127.0.0.1/upload` | observed | form-markup | f |
| GET | `http://127.0.0.1:37471/` | observed | crawler | - |
| DELETE | `http://127.0.0.1:37471/api/v1/items/{id}` | documented | openapi | - |
| GET | `http://127.0.0.1:37471/api/v1/items/{id}` | documented | openapi | id |
| GET | `http://127.0.0.1:37471/api/v1/users` | documented | openapi | - |
| POST | `http://127.0.0.1:37471/api/v1/users` | documented | openapi | email, id, isAdmin, name, role |
| UNKNOWN | `http://127.0.0.1:37471/api/v1/users` | inferred | js-analysis | - |
| GET | `http://127.0.0.1:37471/comments` | observed | crawler | - |
| POST | `http://127.0.0.1:37471/comments` | observed | form-markup | text |
| GET | `http://127.0.0.1:37471/dom` | observed | crawler | - |
| GET | `http://127.0.0.1:37471/fetch?url=http%3A%2F%2Fexample.invalid%2F` | observed | crawler | url |
| GET | `http://127.0.0.1:37471/file?name=readme.txt` | observed | crawler | name |
| GET | `http://127.0.0.1:37471/greet?name=x` | observed | crawler | name |
| GET | `http://127.0.0.1:37471/item?id=1` | observed | crawler | id |
| GET | `http://127.0.0.1:37471/lookup?dn=a&name=b&u=1` | observed | crawler | dn, name, u |
| GET | `http://127.0.0.1:37471/merge?a=1` | observed | crawler | a |
| GET | `http://127.0.0.1:37471/ping?host=127.0.0.1` | observed | crawler | host |
| GET | `http://127.0.0.1:37471/profile` | observed | crawler | - |
| GET | `http://127.0.0.1:37471/redir?url=%2F` | observed | crawler | url |
| GET | `http://127.0.0.1:37471/reset` | observed | crawler | - |
| GET | `http://127.0.0.1:37471/reset?token=synthetic` | observed | crawler | token |
| GET | `http://127.0.0.1:37471/search` | observed | form-markup | q |
| GET | `http://127.0.0.1:37471/search?q=test` | observed | crawler | q |
| GET | `http://127.0.0.1:37471/upload` | observed | crawler | - |

### Application architecture graph

63 node(s), 87 edge(s). Edges labelled inferred were derived from references and were not executed.

```mermaid
graph LR
  nmap_2718fb410aaf28["127.0.0.1:37471"]
  nmap_18ff09141a19f7["Lab"]
  nmap_ec695529067d35["/comments"]
  nmap_201bce267c2f9c["/dom"]
  nmap_8b61519a13b9c0["/fetch"]
  nmap_07fe004aa6f5c7["/file"]
  nmap_8f541226953aad["/greet"]
  nmap_9b969693d71968["/item"]
  nmap_9a3119c21c2219["/lookup"]
  nmap_f4da40d84dd68a["/merge"]
  nmap_a9cb62bcd804e6["/ping"]
  nmap_e6b98195597c55["/profile"]
  nmap_d65a31ebaa4959["Lab"]
  nmap_6f34d3d7a750a4["/reset"]
  nmap_05c23f64d416d0["/reset"]
  nmap_4ad9fb9da95c1c["/search"]
  nmap_f685dad032f899["/upload"]
  nmap_b2775ad1878455["/app.js"]
  nmap_a5f462a3c4bbb4["GET /search"]
  nmap_fe0ccdf7f49275["POST /comments"]
  nmap_aca13ee0972c80["GET /search"]
  nmap_31102f340b540b["POST /upload"]
  nmap_978c9a08e3604b["POST /upload"]
  nmap_1e933926a2a301["GET /"]
  nmap_49ef82ce7c3d1d["DELETE /api/v1/items/{id}"]
  nmap_f6f6d011cab114["GET /api/v1/items/{id}"]
  nmap_b88c7e92112b6b["GET /api/v1/users"]
  nmap_f79e8769ba8c38["POST /api/v1/users"]
  nmap_ad40e939eda38e["UNKNOWN /api/v1/users"]
  nmap_aa7d7d79ccbe01["GET /comments"]
  nmap_9ccedf9857cf79["POST /comments"]
  nmap_e8cc836d9f6a7a["GET /dom"]
  nmap_0b14c957ae7333["GET /fetch"]
  nmap_5067389af6801f["GET /file"]
  nmap_bfa17db7a96e8e["GET /greet"]
  nmap_409278c15d0514["GET /item"]
  nmap_da02ac34a6c5a6["GET /lookup"]
  nmap_e660820c92baec["GET /merge"]
  nmap_1aa4cbbc64a26c["GET /ping"]
  nmap_7baaf776c18e10["GET /profile"]
  nmap_980ce2aebfd810["GET /redir"]
  nmap_345490c4687951["GET /reset"]
  nmap_8f2de8b81fe79f["GET /reset"]
  nmap_61978941f5ede9["GET /search"]
  nmap_60f410b38d8312["GET /search"]
  nmap_50c7c8d4b7dbe8["GET /upload"]
  nmap_dd1bc62b8f8008["Apache HTTP Server 2.4.49"]
  nmap_b68cda988f6082["PHP 7.4.3"]
  nmap_04d8afc07f2ce0["/openapi.json"]
  nmap_b8dda3e3416b37["Content-Security-Policy"]
  nmap_12807956082417["Strict-Transport-Security"]
  nmap_c0ad9c26c5d1bb["X-Frame-Options"]
  nmap_6b6e3e0ffd29d9["X-Content-Type-Options"]
  nmap_6043a38849f294["Referrer-Policy"]
  nmap_12134c9b797214["Permissions-Policy"]
  nmap_d16228487b2710["CSRF token or equivalent protection"]
  nmap_015e3e568415de["POST form without an observed CSRF token field"]
  nmap_93ca9d4fb4a0f4["POST form without an observed CSRF token field"]
  nmap_2e4c1100ee12bc["Cookie transport and script-access attributes"]
  nmap_8d3b9fe2100b47["Mixed active/passive content"]
  nmap_6184d20eebd8bf["API operation declares no security requirement"]
  nmap_47d40b9a8b525e["API operation declares no security requirement"]
  nmap_86172033237e18["API operation declares no security requirement"]
  nmap_2718fb410aaf28 -->|contains_page| nmap_18ff09141a19f7
  nmap_2718fb410aaf28 -->|contains_page| nmap_ec695529067d35
  nmap_2718fb410aaf28 -->|contains_page| nmap_201bce267c2f9c
  nmap_2718fb410aaf28 -->|contains_page| nmap_8b61519a13b9c0
  nmap_2718fb410aaf28 -->|contains_page| nmap_07fe004aa6f5c7
  nmap_2718fb410aaf28 -->|contains_page| nmap_8f541226953aad
  nmap_2718fb410aaf28 -->|contains_page| nmap_9b969693d71968
  nmap_2718fb410aaf28 -->|contains_page| nmap_9a3119c21c2219
  nmap_2718fb410aaf28 -->|contains_page| nmap_f4da40d84dd68a
  nmap_2718fb410aaf28 -->|contains_page| nmap_a9cb62bcd804e6
  nmap_2718fb410aaf28 -->|contains_page| nmap_e6b98195597c55
  nmap_2718fb410aaf28 -->|contains_page| nmap_d65a31ebaa4959
  nmap_2718fb410aaf28 -->|contains_page| nmap_6f34d3d7a750a4
  nmap_2718fb410aaf28 -->|contains_page| nmap_05c23f64d416d0
  nmap_2718fb410aaf28 -->|contains_page| nmap_4ad9fb9da95c1c
  nmap_2718fb410aaf28 -->|contains_page| nmap_f685dad032f899
  nmap_18ff09141a19f7 -->|navigates_to| nmap_ec695529067d35
  nmap_18ff09141a19f7 -->|navigates_to| nmap_201bce267c2f9c
  nmap_18ff09141a19f7 -->|navigates_to| nmap_07fe004aa6f5c7
  nmap_18ff09141a19f7 -->|navigates_to| nmap_8f541226953aad
  nmap_18ff09141a19f7 -->|navigates_to| nmap_9b969693d71968
  nmap_18ff09141a19f7 -->|navigates_to| nmap_f4da40d84dd68a
  nmap_18ff09141a19f7 -->|navigates_to| nmap_a9cb62bcd804e6
  nmap_18ff09141a19f7 -->|navigates_to| nmap_e6b98195597c55
  nmap_18ff09141a19f7 -->|navigates_to| nmap_6f34d3d7a750a4
  nmap_18ff09141a19f7 -->|navigates_to| nmap_4ad9fb9da95c1c
  nmap_18ff09141a19f7 -->|navigates_to| nmap_f685dad032f899
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_ec695529067d35
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_201bce267c2f9c
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_07fe004aa6f5c7
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_8f541226953aad
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_9b969693d71968
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_f4da40d84dd68a
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_a9cb62bcd804e6
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_e6b98195597c55
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_6f34d3d7a750a4
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_4ad9fb9da95c1c
  nmap_d65a31ebaa4959 -->|navigates_to| nmap_f685dad032f899
  nmap_6f34d3d7a750a4 -->|navigates_to| nmap_05c23f64d416d0
  nmap_18ff09141a19f7 -->|loads_resource| nmap_b2775ad1878455
  nmap_d65a31ebaa4959 -->|loads_resource| nmap_b2775ad1878455
  nmap_18ff09141a19f7 -->|contains_form| nmap_a5f462a3c4bbb4
  nmap_ec695529067d35 -->|contains_form| nmap_fe0ccdf7f49275
  nmap_d65a31ebaa4959 -->|contains_form| nmap_aca13ee0972c80
  nmap_f685dad032f899 -->|contains_form| nmap_31102f340b540b
  nmap_31102f340b540b -->|submits_to| nmap_978c9a08e3604b
  nmap_18ff09141a19f7 -->|requests_endpoint| nmap_1e933926a2a301
  nmap_b2775ad1878455 -->|references_endpoint| nmap_ad40e939eda38e
  nmap_ec695529067d35 -->|requests_endpoint| nmap_aa7d7d79ccbe01
  nmap_fe0ccdf7f49275 -->|submits_to| nmap_9ccedf9857cf79
  nmap_201bce267c2f9c -->|requests_endpoint| nmap_e8cc836d9f6a7a
  nmap_8b61519a13b9c0 -->|requests_endpoint| nmap_0b14c957ae7333
  nmap_07fe004aa6f5c7 -->|requests_endpoint| nmap_5067389af6801f
  nmap_8f541226953aad -->|requests_endpoint| nmap_bfa17db7a96e8e
  nmap_9b969693d71968 -->|requests_endpoint| nmap_409278c15d0514
  nmap_9a3119c21c2219 -->|requests_endpoint| nmap_da02ac34a6c5a6
  nmap_f4da40d84dd68a -->|requests_endpoint| nmap_e660820c92baec
  nmap_a9cb62bcd804e6 -->|requests_endpoint| nmap_1aa4cbbc64a26c
  nmap_e6b98195597c55 -->|requests_endpoint| nmap_7baaf776c18e10
  nmap_d65a31ebaa4959 -->|requests_endpoint| nmap_980ce2aebfd810
  nmap_6f34d3d7a750a4 -->|requests_endpoint| nmap_345490c4687951
  nmap_05c23f64d416d0 -->|requests_endpoint| nmap_8f2de8b81fe79f
  nmap_a5f462a3c4bbb4 -->|submits_to| nmap_61978941f5ede9
  nmap_aca13ee0972c80 -->|submits_to| nmap_61978941f5ede9
  nmap_4ad9fb9da95c1c -->|requests_endpoint| nmap_60f410b38d8312
  nmap_f685dad032f899 -->|requests_endpoint| nmap_50c7c8d4b7dbe8
  nmap_2718fb410aaf28 -->|uses_technology| nmap_dd1bc62b8f8008
  nmap_2718fb410aaf28 -->|uses_technology| nmap_b68cda988f6082
  nmap_2718fb410aaf28 -->|describes_api| nmap_04d8afc07f2ce0
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_b8dda3e3416b37
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_12807956082417
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_c0ad9c26c5d1bb
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_6b6e3e0ffd29d9
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_6043a38849f294
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_12134c9b797214
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_d16228487b2710
  nmap_015e3e568415de -->|concerns| nmap_fe0ccdf7f49275
  nmap_93ca9d4fb4a0f4 -->|concerns| nmap_31102f340b540b
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_2e4c1100ee12bc
  nmap_2718fb410aaf28 -->|has_control_observation| nmap_8d3b9fe2100b47
  nmap_6184d20eebd8bf -->|concerns| nmap_49ef82ce7c3d1d
  nmap_47d40b9a8b525e -->|concerns| nmap_f6f6d011cab114
  nmap_86172033237e18 -->|concerns| nmap_f79e8769ba8c38
  nmap_04d8afc07f2ce0 -->|documents_endpoint| nmap_49ef82ce7c3d1d
  nmap_04d8afc07f2ce0 -->|documents_endpoint| nmap_f6f6d011cab114
  nmap_04d8afc07f2ce0 -->|documents_endpoint| nmap_b88c7e92112b6b
  nmap_04d8afc07f2ce0 -->|documents_endpoint| nmap_f79e8769ba8c38
```

### Red Team Intelligence Graph

| Path | Start | Status | Hypotheses |
|---|---|---|---|
| PATH-001 | `http://127.0.0.1:37471/` | observed | - |
| PATH-002 | `http://127.0.0.1:37471/comments` | observed | - |
| PATH-003 | `http://127.0.0.1:37471/dom` | observed | - |
| PATH-004 | `http://127.0.0.1:37471/fetch?url=http%3A%2F%2Fexample.invalid%2F` | observed | - |
| PATH-005 | `http://127.0.0.1:37471/file?name=readme.txt` | observed | - |
| PATH-006 | `http://127.0.0.1:37471/greet?name=x` | observed | - |
| PATH-007 | `http://127.0.0.1:37471/item?id=1` | observed | - |
| PATH-008 | `http://127.0.0.1:37471/lookup?dn=a&name=b&u=1` | observed | - |
| PATH-009 | `http://127.0.0.1:37471/merge?a=1` | observed | - |
| PATH-010 | `http://127.0.0.1:37471/ping?host=127.0.0.1` | observed | - |
| PATH-011 | `http://127.0.0.1:37471/profile` | observed | - |
| PATH-012 | `http://127.0.0.1:37471/redir?url=%2F` | observed | - |
| PATH-013 | `http://127.0.0.1:37471/reset` | observed | - |
| PATH-014 | `http://127.0.0.1:37471/reset?token=synthetic` | observed | - |
| PATH-015 | `http://127.0.0.1:37471/search?q=test` | observed | - |
| PATH-016 | `http://127.0.0.1:37471/upload` | observed | - |
| PATH-017 | `http://127.0.0.1:37471/` | observed | - |
| PATH-018 | `http://127.0.0.1:37471/comments` | research_hypothesis | HYP-001 |
| PATH-019 | `http://127.0.0.1:37471/redir?url=%2F` | observed | - |
| PATH-020 | `http://127.0.0.1:37471/upload` | research_hypothesis | HYP-002 |
| PATH-021 | `http://127.0.0.1/upload` | research_hypothesis | HYP-002 |
| PATH-022 | `http://127.0.0.1:37471/api/v1/items/{id}` | research_hypothesis | HYP-003 |
| PATH-023 | `http://127.0.0.1:37471/api/v1/items/{id}` | research_hypothesis | HYP-004 |
| PATH-024 | `http://127.0.0.1:37471/api/v1/users` | research_hypothesis | HYP-005 |
| PATH-025 | `http://127.0.0.1:37471/api/v1/users` | inferred | - |
| PATH-026 | `http://127.0.0.1:37471/comments` | research_hypothesis | HYP-001 |

Trust boundaries:

- Browser / server boundary (inferred): Boundary inferred from observed HTTP pages, forms or endpoints

### Security-control coverage

| Control | Result | Inspected | Tested | Notes |
|---|---|---|---|---|
| Content-Security-Policy | not_observed | yes | no | Content-Security-Policy was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| Strict-Transport-Security | not_observed | yes | no | Strict-Transport-Security was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| X-Frame-Options | not_observed | yes | no | X-Frame-Options was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| X-Content-Type-Options | not_observed | yes | no | X-Content-Type-Options was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| Referrer-Policy | not_observed | yes | no | Referrer-Policy was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| Permissions-Policy | not_observed | yes | no | Permissions-Policy was not observed on the recorded responses. This does not prove the control is absent elsewhere or unenforced. |
| CSRF token or equivalent protection | not_observed | yes | no | A hidden token is neither required nor sufficient; server-side enforcement and Origin/SameSite behaviour were not tested. |
| Cookie transport and script-access attributes | some_attributes_missing | yes | no | Secure/HttpOnly/SameSite presence was read from Set-Cookie attributes. Cookie value secrecy and session behaviour were not tested. Observed gaps: sessionid on http://127.0.0.1:37471/, profile on http://127.0.0.1:37471/profile, sessionid on http://127.0.0.1:37471/redir?url=%2F, sessionid on http://127.0.0.1:37471/search?q=test. |
| Mixed active/passive content | not_observed | yes | no | HTTP references on HTTPS pages were observed. Browser blocking or execution was not exercised. |

### Research hypotheses (unverified; not findings)

- **HYP-001 — POST form without an observed CSRF token field**
  - Status: unverified; confidence: low; CWE: CWE-352; asset: `http://127.0.0.1:37471/comments`
  - Observed: Form on http://127.0.0.1:37471/comments submits text to http://127.0.0.1:37471/comments without a hidden CSRF/nonce field in the observed markup.
  - Expected control: A server-validated anti-CSRF control, or an equivalent combination of Origin/Referer validation and SameSite cookies appropriate to the flow.
  - Unknown: Server-side CSRF enforcement, cookie SameSite behaviour, Origin/Referer checks and whether the action changes state were not established.
  - Verification: Review the handler and session cookie policy; then, with synthetic accounts and non-production records, compare an authenticated state-changing request with and without the token. Do not modify production records.
- **HYP-002 — POST form without an observed CSRF token field**
  - Status: unverified; confidence: low; CWE: CWE-352; asset: `http://127.0.0.1/upload`
  - Observed: Form on http://127.0.0.1:37471/upload submits f to http://127.0.0.1/upload without a hidden CSRF/nonce field in the observed markup.
  - Expected control: A server-validated anti-CSRF control, or an equivalent combination of Origin/Referer validation and SameSite cookies appropriate to the flow.
  - Unknown: Server-side CSRF enforcement, cookie SameSite behaviour, Origin/Referer checks and whether the action changes state were not established.
  - Verification: Review the handler and session cookie policy; then, with synthetic accounts and non-production records, compare an authenticated state-changing request with and without the token. Do not modify production records.
- **HYP-003 — API operation declares no security requirement**
  - Status: unverified; confidence: low; CWE: CWE-306; asset: `http://127.0.0.1:37471/api/v1/items/{id}`
  - Observed: The OpenAPI document describes DELETE /api/v1/items/{id} without a security requirement on the operation or document.
  - Expected control: The operation should require the intended authentication and authorization, or the specification should accurately describe an intentionally public operation.
  - Unknown: Whether the deployed service enforces authentication outside the specification was not tested.
  - Verification: Review the handler and gateway policy; then use authorized synthetic identities to compare unauthenticated and authenticated responses without changing data.
- **HYP-004 — API operation declares no security requirement**
  - Status: unverified; confidence: low; CWE: CWE-306; asset: `http://127.0.0.1:37471/api/v1/items/{id}`
  - Observed: The OpenAPI document describes GET /api/v1/items/{id} without a security requirement on the operation or document.
  - Expected control: The operation should require the intended authentication and authorization, or the specification should accurately describe an intentionally public operation.
  - Unknown: Whether the deployed service enforces authentication outside the specification was not tested.
  - Verification: Review the handler and gateway policy; then use authorized synthetic identities to compare unauthenticated and authenticated responses without changing data.
- **HYP-005 — API operation declares no security requirement**
  - Status: unverified; confidence: low; CWE: CWE-306; asset: `http://127.0.0.1:37471/api/v1/users`
  - Observed: The OpenAPI document describes POST /api/v1/users without a security requirement on the operation or document.
  - Expected control: The operation should require the intended authentication and authorization, or the specification should accurately describe an intentionally public operation.
  - Unknown: Whether the deployed service enforces authentication outside the specification was not tested.
  - Verification: Review the handler and gateway policy; then use authorized synthetic identities to compare unauthenticated and authenticated responses without changing data.

### Authorization matrix

No identity-based authorization comparison was recorded. The matrix is unassessed, not proof of correct access control.

### Security assumption ledger

| ID | Assumption | Basis | Impact | Status |
|---|---|---|---|---|
| ASM-001 | No browser runtime observations were recorded. | Browser capability status: Playwright Python package is not installed (ModuleNotFoundError). | Client-side routing, DOM state, JavaScript execution and browser-enforced controls were not established. | open |
| ASM-002 | No authorized test identities were supplied. | Authenticated and cross-identity behaviour was not exercised. | Authorization, access control and authenticated business logic remain unassessed. | open |
| ASM-003 | No application source code was supplied. | Source and runtime correlation requires an authorized local codebase. | Server-side validation, route registration and data flow could not be reviewed. | open |
| ASM-004 | Security controls were inspected for presence, not tested for effectiveness. | Header, cookie and form attributes were observed; no control bypass or enforcement test was performed. | A present control may be misconfigured, and an absent header may be enforced elsewhere. | open |
| ASM-005 | A missing finding does not mean the application is secure. | Coverage is limited to executed tests against observed assets. | Do not infer security from absence of findings; review the coverage and this ledger. | open |

### Scan plan rationale

Registered: 153; selected: 50; decisions: {'context_not_observed': 103, 'needs_operator_input': 3, 'selected': 47}.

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
| web | 31 | 31 | 12 | 2 | 17 | 41.4% |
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
