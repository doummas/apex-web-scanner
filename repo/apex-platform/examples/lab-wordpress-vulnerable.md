# APEX Complete technical security assessment Report

- Target: `http://127.0.0.1:42303`
- Profile: wordpress
- Status: completed
- Scan ID: 33b51c934025
- Scan tool version: 0.11.0
- Generated: 2026-12-19T23:51:53Z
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
| CONFIRMED | 11 |
| POTENTIAL | 4 |
| INFORMATIONAL | 4 |
| RESEARCH_CANDIDATE | 0 |
| RESEARCH_VALIDATED | 0 |

| Severity | Count |
|---|---|
| critical | 0 |
| high | 3 |
| medium | 4 |
| low | 5 |
| info | 7 |

Included in this template: 19 of 19 findings.

## Evidence-based assessment narrative

This narrative is deterministic and derived from persisted scan records. Statements labelled inference require human review and do not change finding state.

- **Observation:** APEX recorded an assessment of http://127.0.0.1:42303 using the wordpress profile with final status completed. (basis: scan.target, scan.profile, scan.status).
- **Observation:** Module execution outcomes were: done 10. (basis: scan.modules).
- **Observation:** Recorded test outcomes were: executed 21, not_applicable 12. A test outcome is a scanner execution result, not a vulnerability conclusion. (basis: scan.test_runs).
- **Observation:** The report selection contains 11 CONFIRMED, 4 INFORMATIONAL, 4 POTENTIAL findings; severity totals are 3 high, 7 info, 5 low, 4 medium. (basis: selected report findings).
- **Inference:** 11 finding(s) satisfy their recorded confirmation policy. Confirmation remains bounded by the rule's documented evidence requirements. (basis: finding.state and finding.report.verification). Human review required.
- **Observation:** 4 potential finding(s) require manual review; they are not presented as confirmed vulnerabilities. (basis: finding.state).
- **Inference:** Highest-priority remediation candidates, based on recorded severity and state, are: APX-9B8C838BE1 Arbitrary origin reflected with credentials; APX-5A1D7FB5C7 Possible backup/export exposed: /wp-config.php.bak; APX-630B5BF8AA plugin apex-demo-gallery 1.2.0: affected-version match APEXLAB-PLG-0001. (basis: finding.severity and finding.state). Human review required.
- **Limitation:** Coverage gaps recorded by domain: ai: 4 not run, 0 not applicable; api: 9 not run, 0 not applicable; blockchain: 2 not run, 0 not applicable; cicd: 1 not run, 0 not applicable; cloud: 5 not run, 0 not applicable; container: 5 not run, 0 not applicable; database: 6 not run, 0 not applicable; desktop: 3 not run, 0 not applicable. (basis: scan.coverage.domains).
- **Observation:** Coverage records 21 executed tests of 153 implemented tests, with 120 recorded as not run. (basis: scan.coverage.totals).

## Findings

### [CONFIRMED] Arbitrary origin reflected with credentials

- Rule: WEB-CORS-001  Severity: high  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `/`
- CWE: CWE-942  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: 2/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true
- Verification: two independent observations agree
- Explanation: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Remediation: Use a strict origin allowlist; never reflect arbitrary origins with credentials
- Limitations: -

  - Evidence (http_exchange): Origin https://apex-probe-a.invalid reflected with credentials [http://127.0.0.1:42303] sha256=7a620dc87f26
  - Evidence (http_exchange): Origin https://apex-probe-b.invalid reflected with credentials [http://127.0.0.1:42303] sha256=88361c9e6338

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: two independent observations agree

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `c0d151d0b3d7` http_exchange: Origin https://apex-probe-a.invalid reflected with credentials
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `7a620dc87f267e8c8489a81bcb86cd3c9b4f2d38ca1c4e566079ae7a5e71e8ac`
  Detail (sealed/redacted): ACAO: https://apex-probe-a.invalid
ACAC: true
- `4a020b2958c2` http_exchange: Origin https://apex-probe-b.invalid reflected with credentials
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:52Z  SHA-256: `88361c9e633899365e045b73ecd05f2f0ae728c69056901218fbd8a030c0b24f`
  Detail (sealed/redacted): ACAO: https://apex-probe-b.invalid
ACAC: true

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WEB-CORS-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): 2/2 distinct unrelated origins were reflected with Access-Control-Allow-Credentials: true
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 2 evidence item(s): http_exchange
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

### [CONFIRMED] Possible backup/export exposed: /wp-config.php.bak

- Rule: WP-CFG-003  Severity: high  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `/wp-config.php.bak`
- CWE: CWE-538  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Metadata indicates a non-HTML resource at a common backup path. Never downloaded.
- Verification: two independent observations agree
- Explanation: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Remediation: Remove backups from web root
- Limitations: Never downloaded or read

  - Evidence (http_exchange): HEAD /wp-config.php.bak -> 200 [http://127.0.0.1:42303/wp-config.php.bak] sha256=635fcfd3039e
  - Evidence (http_exchange): 1-byte range request -> 200 [http://127.0.0.1:42303/wp-config.php.bak] sha256=02b21bb07004

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: /wp-config.php.bak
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

- Module: wordpress
- Detection method: HEAD for fixed backup names of wp-config and common exports
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:53Z
- Execution status: executed at 2026-12-19T23:51:53Z
- Evidence source: http://127.0.0.1:42303/wp-config.php.bak
- Detection rationale: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Test conditions: HEAD for fixed backup names of wp-config and common exports

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Existence checked with HEAD plus a one-byte range request; body content is never downloaded or stored. Soft-404 baseline compared.
- Known limitations: Never downloaded or read
- Exploitation established: no

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: two independent observations agree

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: /wp-config.php.bak
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /wp-config.php.bak
- HTTP method: HEAD
- Parameter: Not recorded
- Safe reproduction procedure: HEAD for fixed backup names of wp-config and common exports. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Metadata indicates a non-HTML resource at a common backup path. Never downloaded.
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Never downloaded or read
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
- Permanent fix: Remove backups from web root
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

- `7dd18755d726` http_exchange: HEAD /wp-config.php.bak -> 200
  Source: `http://127.0.0.1:42303/wp-config.php.bak`  Collected: 2026-12-19T23:51:52Z  SHA-256: `635fcfd3039ed20e5fd365d534c8cdd5decb0f8437baa5b93839deac396a8fa7`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303/wp-config.php.bak
content-type: application/octet-stream
- `772048004c39` http_exchange: 1-byte range request -> 200
  Source: `http://127.0.0.1:42303/wp-config.php.bak`  Collected: 2026-12-19T23:51:52Z  SHA-256: `02b21bb07004af40aced4dd52f5052089e291e9e149a6e4e151d9096903b5877`
  Detail (sealed/redacted): body not retained

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:53Z): Rule WP-CFG-003 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Metadata indicates a non-HTML resource at a common backup path. Never downloaded.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 2 evidence item(s): http_exchange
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

### [CONFIRMED] Cookie 'sessionid': missing HttpOnly, missing SameSite

- Rule: WEB-COOKIE-001  Severity: medium  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `sessionid`
- CWE: CWE-614, CWE-1004, CWE-1275  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: Set-Cookie for sessionid missing HttpOnly, missing SameSite
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Set Secure; HttpOnly; SameSite=Lax/Strict on session cookies
- Limitations: Judging whether a cookie is a session cookie is name-heuristic

  - Evidence (http_exchange): Set-Cookie header [http://127.0.0.1:42303] sha256=060dd20083a9

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `6ecbc0c7176e` http_exchange: Set-Cookie header
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `060dd20083a98659a478e884b412b86d0617526e176b644b2b836e8ca3ac10c4`
  Detail (sealed/redacted): sessionid=lab123; Path=/

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-COOKIE-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): Set-Cookie for sessionid missing HttpOnly, missing SameSite
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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

### [CONFIRMED] debug.log appears publicly accessible

- Rule: WP-CFG-002  Severity: medium  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `/wp-content/debug.log`
- CWE: CWE-532, CWE-538  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Metadata requests indicate a non-HTML debug.log is served. Content not downloaded.
- Verification: two independent observations agree
- Explanation: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Remediation: Disable WP_DEBUG_LOG or move log outside web root
- Limitations: -

  - Evidence (http_exchange): HEAD /wp-content/debug.log -> 200 [http://127.0.0.1:42303/wp-content/debug.log] sha256=c48a0942e778
  - Evidence (http_exchange): 1-byte range request -> 200 [http://127.0.0.1:42303/wp-content/debug.log] sha256=5621b3550edc

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: /wp-content/debug.log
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

- Module: wordpress
- Detection method: HEAD wp-content/debug.log with soft-404 baseline
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: http://127.0.0.1:42303/wp-content/debug.log
- Detection rationale: CONFIRMED: verification criteria met: two independent observations agree. Independent evidence items: 2.
- Test conditions: HEAD wp-content/debug.log with soft-404 baseline

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 2
- Independent corroboration: 2 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: debug.log must return text/plain with log-like content, not an HTML soft-404; contents are never stored.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: two independent observations agree

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: /wp-content/debug.log
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /wp-content/debug.log
- HTTP method: HEAD
- Parameter: Not recorded
- Safe reproduction procedure: HEAD wp-content/debug.log with soft-404 baseline. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Metadata requests indicate a non-HTML debug.log is served. Content not downloaded.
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
- Permanent fix: Disable WP_DEBUG_LOG or move log outside web root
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

- `5b6ccf546004` http_exchange: HEAD /wp-content/debug.log -> 200
  Source: `http://127.0.0.1:42303/wp-content/debug.log`  Collected: 2026-12-19T23:51:52Z  SHA-256: `c48a0942e778eb114531be6b96c090f9a0f35e0c167ea1f5cf07c79399f3a2e1`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303/wp-content/debug.log
content-type: text/plain
- `2b4b19636291` http_exchange: 1-byte range request -> 200
  Source: `http://127.0.0.1:42303/wp-content/debug.log`  Collected: 2026-12-19T23:51:52Z  SHA-256: `5621b3550edcbbef7ab0dc9cbdc1627881761fa7cba8aef8b8a148cb9d0c7ebf`
  Detail (sealed/redacted): body not retained

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-CFG-002 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Metadata requests indicate a non-HTML debug.log is served. Content not downloaded.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 2 evidence item(s): http_exchange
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

### [CONFIRMED] Directory listing enabled on uploads

- Rule: WP-CFG-004  Severity: medium  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `/wp-content/uploads/`
- CWE: CWE-548  CVE: -
- First seen: 2026-12-19T23:51:53Z  Last observed: 2026-12-19T23:51:53Z
- Observation: Autoindex page returned
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Disable autoindex
- Limitations: -

  - Evidence (http_exchange): GET /wp-content/uploads/ shows index [http://127.0.0.1:42303/wp-content/uploads/] sha256=d3fb40a55a38

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: /wp-content/uploads/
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

- Module: wordpress
- Detection method: GET wp-content/uploads/ and match index signature
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:53Z
- Execution status: executed at 2026-12-19T23:51:53Z
- Evidence source: http://127.0.0.1:42303/wp-content/uploads/
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: GET wp-content/uploads/ and match index signature

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Requires an 'Index of' directory-listing signature in the response, not just HTTP 200.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: /wp-content/uploads/
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /wp-content/uploads/
- HTTP method: GET
- Parameter: Not recorded
- Safe reproduction procedure: GET wp-content/uploads/ and match index signature. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Autoindex page returned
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
- Permanent fix: Disable autoindex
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

- `ce4d424b9751` http_exchange: GET /wp-content/uploads/ shows index
  Source: `http://127.0.0.1:42303/wp-content/uploads/`  Collected: 2026-12-19T23:51:53Z  SHA-256: `d3fb40a55a38c19e2aec1df7c6f7503912c6520435730f124f3fe0c32862efb1`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303/wp-content/uploads/
content-type: text/html

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:53Z): Rule WP-CFG-004 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:53Z): Autoindex page returned
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:53Z): 1 evidence item(s): http_exchange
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

### [CONFIRMED] Missing Clickjacking protection

- Rule: WEB-HDR-001  Severity: low  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `Clickjacking protection`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: Neither X-Frame-Options nor CSP frame-ancestors present
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): Neither X-Frame-Options nor CSP frame-ancestors present [http://127.0.0.1:42303] sha256=07c23b97d544

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `bf9ec3c3488e` http_exchange: Neither X-Frame-Options nor CSP frame-ancestors present
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `07c23b97d544dea2b0704810d7eda8f7484b6545a1d0496eb339739387292088`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): Neither X-Frame-Options nor CSP frame-ancestors present
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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
- Asset: `http://127.0.0.1:42303`  Component: `Content-Security-Policy`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: No Content-Security-Policy header
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): No Content-Security-Policy header [http://127.0.0.1:42303] sha256=27d75fe9e850

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `e51e14e0911f` http_exchange: No Content-Security-Policy header
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `27d75fe9e850dca299dc2de150f637c45f35fcaa59174d1ad0a4708009278f0e`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): No Content-Security-Policy header
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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
- Asset: `http://127.0.0.1:42303`  Component: `X-Content-Type-Options`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: X-Content-Type-Options: nosniff is missing
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): X-Content-Type-Options: nosniff is missing [http://127.0.0.1:42303] sha256=35ff025f5fb6

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `63ba5f435b9e` http_exchange: X-Content-Type-Options: nosniff is missing
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `35ff025f5fb6a2211db386a0f4bd51ea7b525e91deca531466375f9bbe6faf64`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): X-Content-Type-Options: nosniff is missing
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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
- Asset: `http://127.0.0.1:42303`  Component: `server`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: server: Apache/2.4.49 (Unix) PHP/7.4.3
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Suppress version banners
- Limitations: Disclosure is low risk by itself

  - Evidence (http_exchange): server header contains a version [http://127.0.0.1:42303] sha256=ee070bdba06f

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `cdfee1fb0e17` http_exchange: server header contains a version
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `ee070bdba06fd24b7ddad96563fbcd013d59cd713b1b93693eca2c3c1101bde8`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-INFO-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): server: Apache/2.4.49 (Unix) PHP/7.4.3
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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
- Asset: `http://127.0.0.1:42303`  Component: `x-powered-by`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: x-powered-by: PHP/7.4.3
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Suppress version banners
- Limitations: Disclosure is low risk by itself

  - Evidence (http_exchange): x-powered-by header contains a version [http://127.0.0.1:42303] sha256=81e6821f14ce

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `243817a6337f` http_exchange: x-powered-by header contains a version
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `81e6821f14ce2ad226978a4b9a58febfea8ffa2e0b58a989c0649d36931e1eb5`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-INFO-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): x-powered-by: PHP/7.4.3
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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

### [CONFIRMED] readme.html discloses WordPress version

- Rule: WP-CFG-005  Severity: info  Confidence: high
- Asset: `http://127.0.0.1:42303`  Component: `/readme.html`
- CWE: CWE-200  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Default readme.html is publicly reachable and states a version
- Verification: directly observable in a single response and repeatable
- Explanation: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Remediation: Remove readme.html
- Limitations: -

  - Evidence (http_exchange): GET /readme.html -> 200 [http://127.0.0.1:42303/readme.html] sha256=aff29b532743

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: /readme.html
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

- Module: wordpress
- Detection method: GET readme.html and parse
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: http://127.0.0.1:42303/readme.html
- Detection rationale: CONFIRMED: verification criteria met: directly observable in a single response and repeatable. Independent evidence items: 1.
- Test conditions: GET readme.html and parse

#### Verification

- Status: Verified by the declared deterministic or multi-evidence criteria
- Reproduction: verified_in_scan
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: high — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: readme.html must contain a WordPress version string; reported as information disclosure only.
- Known limitations: Not recorded
- Exploitation established: no

  - 2026-12-19T23:51:53Z: CONFIRMED -> CONFIRMED: verification criteria met: directly observable in a single response and repeatable

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: /readme.html
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /readme.html
- HTTP method: GET
- Parameter: Not recorded
- Safe reproduction procedure: GET readme.html and parse. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Default readme.html is publicly reachable and states a version
- Verification outcome: Verified by the declared deterministic or multi-evidence criteria
- Reproducibility limitations: Not recorded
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
- Permanent fix: Remove readme.html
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

- `811b9021a9f8` http_exchange: GET /readme.html -> 200
  Source: `http://127.0.0.1:42303/readme.html`  Collected: 2026-12-19T23:51:52Z  SHA-256: `aff29b5327438d1a960cf203ac7fabdb7a5c3cf1e6293b1acb3a72a8a8c7e9e8`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303/readme.html
content-type: text/html

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-CFG-005 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Default readme.html is publicly reachable and states a version
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 1 evidence item(s): http_exchange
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

### [POTENTIAL] plugin apex-demo-gallery 1.2.0: affected-version match APEXLAB-PLG-0001

- Rule: WP-PLG-001  Severity: high  Confidence: medium
- Asset: `http://127.0.0.1:42303`  Component: `apex-demo-gallery:APEXLAB-PLG-0001`
- CWE: CWE-1104  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Version-range correlation: version 1.2.0 (exact) is inside affected range, fixed in 1.4.0. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
- Verification: two independent observations agree
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 3.
- Remediation: Update or remove the plugin
- Limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.

  - Evidence (version): asset-ver=1.2.0 [?ver= on 2 asset reference(s)] sha256=8e37ce010e1d
  - Evidence (version): readme-stable-tag=1.2.0 [http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/readme.txt] sha256=800d2d4eab4e
  - Evidence (advisory): APEXLAB-PLG-0001 (apex-lab): Synthetic unauthenticated action in APEX Demo Gallery (lab fixture) [https://example.invalid/apexlab/plg-0001] sha256=7217450ad22a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: Not recorded
- HTTP method: Not recorded
- Parameter: Not recorded
- File: Not recorded
- Line: Not recorded
- Function or method: Not recorded
- Plugin: apex-demo-gallery
- Theme: Not recorded
- Component version: 1.2.0 (exact)
- Affected software version: Not recorded

#### Detection

- Module: wordpress
- Detection method: Plugin identified with >=2 references or readme, version matched to advisory ranges
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: ?ver= on 2 asset reference(s); http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/readme.txt; https://example.invalid/apexlab/plg-0001
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 3.
- Test conditions: Plugin identified with >=2 references or readme, version matched to advisory ranges

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 3
- Independent corroboration: 3 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Single-reference plugins are reported as 'referenced'; unknown versions yield 'potential'
- Known limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.
- Exploitation established: no

  - 2026-12-19T23:51:53Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: apex-demo-gallery:APEXLAB-PLG-0001
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: apex-demo-gallery:APEXLAB-PLG-0001
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Plugin identified with >=2 references or readme, version matched to advisory ranges. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Version-range correlation: version 1.2.0 (exact) is inside affected range, fixed in 1.4.0. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.
- Additional evidence required: two independent observations agree


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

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
- CVSS: 8.1 (version Not recorded)
- CVSS vector: Not recorded
- CVSS note: CVSS is recorded with the finding.
- EPSS: Not recorded
- CISA KEV: Not recorded
- Risk calculation: Impact if the weakness is real; independent of confidence

#### Remediation

- Immediate mitigation: Not recorded
- Permanent fix: Update or remove the plugin
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.

- Reference: https://example.invalid/apexlab/plg-0001

#### Evidence

- `25125ce7aa46` version: asset-ver=1.2.0
  Source: `?ver= on 2 asset reference(s)`  Collected: 2026-12-19T23:51:52Z  SHA-256: `8e37ce010e1d8bd1457e2c7b82ef009d4de70ad4cb0046edbe62415500a283a9`
- `6fe1b8dd7805` version: readme-stable-tag=1.2.0
  Source: `http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/readme.txt`  Collected: 2026-12-19T23:51:52Z  SHA-256: `800d2d4eab4e7df567b1c8d2009971125960c06d7343e5ac0e8557cca8e6886c`
- `385dedf63e8f` advisory: APEXLAB-PLG-0001 (apex-lab): Synthetic unauthenticated action in APEX Demo Gallery (lab fixture)
  Source: `https://example.invalid/apexlab/plg-0001`  Collected: 2026-12-19T23:51:52Z  SHA-256: `7217450ad22a400a433ea90d788e0c3173d2a1641372e7e4c7899a82e2767a8f`
  Detail (sealed/redacted): version 1.2.0 (exact) is inside affected range, fixed in 1.4.0; fixed in 1.4.0

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-PLG-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Version-range correlation: version 1.2.0 (exact) is inside affected range, fixed in 1.4.0. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 3 evidence item(s): advisory, version
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 3.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] WordPress core 6.0.1: affected-version match APEXLAB-WPCORE-0001

- Rule: WP-CORE-001  Severity: medium  Confidence: medium
- Asset: `http://127.0.0.1:42303`  Component: `wordpress:APEXLAB-WPCORE-0001`
- CWE: CWE-1104  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Version-range correlation: version 6.0.1 (exact) is inside affected range, fixed in 6.0.3. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
- Verification: two independent observations agree
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 5.
- Remediation: Update WordPress core
- Limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.

  - Evidence (version): generator-meta=6.0.1 [http://127.0.0.1:42303] sha256=a2babbeb7284
  - Evidence (version): core-asset-ver=6.0.1 [3 wp-includes/wp-admin assets] sha256=9aceaec190bf
  - Evidence (version): rss-generator=6.0.1 [http://127.0.0.1:42303/feed/] sha256=6b87b3b679fb
  - Evidence (version): readme-html=6.0.1 [http://127.0.0.1:42303/readme.html] sha256=7197e51c6328
  - Evidence (advisory): APEXLAB-WPCORE-0001 (apex-lab): Synthetic core issue (lab fixture) [https://example.invalid/apexlab/wpcore-0001] sha256=9ed399191337

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection method: Version evidence from multiple sources matched to advisory ranges
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: 3 wp-includes/wp-admin assets; http://127.0.0.1:42303; http://127.0.0.1:42303/feed/; http://127.0.0.1:42303/readme.html; https://example.invalid/apexlab/wpcore-0001
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 5.
- Test conditions: Version evidence from multiple sources matched to advisory ranges

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 5
- Independent corroboration: 5 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Version must be exact/inferred; unknown versions yield no claim
- Known limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.
- Exploitation established: no

  - 2026-12-19T23:51:53Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: wordpress:APEXLAB-WPCORE-0001
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: wordpress:APEXLAB-WPCORE-0001
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Version evidence from multiple sources matched to advisory ranges. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Version-range correlation: version 6.0.1 (exact) is inside affected range, fixed in 6.0.3. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Version and advisory metadata only; no exploit, payload, or configuration applicability test was performed.
- Additional evidence required: two independent observations agree


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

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
- CVSS: 6.1 (version Not recorded)
- CVSS vector: Not recorded
- CVSS note: CVSS is recorded with the finding.
- EPSS: Not recorded
- CISA KEV: Not recorded
- Risk calculation: Impact if the weakness is real; independent of confidence

#### Remediation

- Immediate mitigation: Not recorded
- Permanent fix: Update WordPress core
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: two independent observations agree
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.

- Reference: https://example.invalid/apexlab/wpcore-0001

#### Evidence

- `421ea0483077` version: generator-meta=6.0.1
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:52Z  SHA-256: `a2babbeb7284f72cd559f2fef997b4709edcdfe949b1ddf36564bc07fdabf6e9`
- `58cdc651de9d` version: core-asset-ver=6.0.1
  Source: `3 wp-includes/wp-admin assets`  Collected: 2026-12-19T23:51:52Z  SHA-256: `9aceaec190bf50ec466f4b025b04ff9fc28d46ae5ae2b24a328b66e671ded9b5`
- `785cacacfd77` version: rss-generator=6.0.1
  Source: `http://127.0.0.1:42303/feed/`  Collected: 2026-12-19T23:51:52Z  SHA-256: `6b87b3b679fb4779fee67893da505424b960b2fb90fb78a8ddf31ee2db9d6047`
- `4fc754a4a178` version: readme-html=6.0.1
  Source: `http://127.0.0.1:42303/readme.html`  Collected: 2026-12-19T23:51:52Z  SHA-256: `7197e51c6328d547c3473988d079c8e97312170d0be0b3172853e9e791949722`
- `fa3d205de8fa` advisory: APEXLAB-WPCORE-0001 (apex-lab): Synthetic core issue (lab fixture)
  Source: `https://example.invalid/apexlab/wpcore-0001`  Collected: 2026-12-19T23:51:52Z  SHA-256: `9ed39919133713c7aca1c63273638b3670a9c920ea7f14b3f2c7f4aacba5feb7`
  Detail (sealed/redacted): version 6.0.1 (exact) is inside affected range, fixed in 6.0.3; fixed in 6.0.3

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-CORE-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Version-range correlation: version 6.0.1 (exact) is inside affected range, fixed in 6.0.3. This establishes that the identified version falls inside an advisory's affected range; it does not establish exploitability, configuration applicability, or that the vulnerability was triggered. Exploitability was not tested.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 5 evidence item(s): advisory, version
1. **Classification** (DERIVED, Not recorded): Recorded state POTENTIAL. POTENTIAL: state unchanged. Independent evidence items: 5.

Discovery provenance complete: yes

#### Provenance labels

- observation: OBSERVED
- affected_component: OBSERVED
- root_cause: NOT_RECORDED
- impact: DERIVED
- remediation: DERIVED
- verification: DERIVED
- evidence: OBSERVED

### [POTENTIAL] Methods advertised: TRACE, PUT, DELETE

- Rule: WEB-METH-001  Severity: low  Confidence: low
- Asset: `http://127.0.0.1:42303`  Component: `TRACE,PUT,DELETE`
- CWE: CWE-749  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: Allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE
- Verification: heuristic indicator; requires manual or lab verification
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 1.
- Remediation: Disable unneeded methods
- Limitations: Allow header may differ from actual enforcement; we do not send state-changing methods

  - Evidence (http_exchange): OPTIONS response [http://127.0.0.1:42303] sha256=e24b9c73970a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `1844ee04120a` http_exchange: OPTIONS response
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `e24b9c73970a3fde3d693a81d58f5efda1bbbbbcb6ca5550809667d61ebf27b7`
  Detail (sealed/redacted): HTTP 204 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 0
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/
allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-METH-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): Allow: GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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

### [POTENTIAL] WordPress 6.0.1 is behind current release 6.5.0

- Rule: WP-CORE-001  Severity: low  Confidence: medium
- Asset: `http://127.0.0.1:42303`  Component: `core-update`
- CWE: CWE-1104  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: Core update available. Older branches may still receive security backports; check the vendor release notes.
- Verification: two independent observations agree
- Explanation: POTENTIAL: state unchanged. Independent evidence items: 1.
- Remediation: Update WordPress core
- Limitations: Vendor backports are not visible remotely

  - Evidence (version): detected 6.0.1 (exact); latest 6.5.0 [api.wordpress.org] sha256=4b87d9220748

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection method: Version evidence from multiple sources matched to advisory ranges
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: api.wordpress.org
- Detection rationale: POTENTIAL: state unchanged. Independent evidence items: 1.
- Test conditions: Version evidence from multiple sources matched to advisory ranges

#### Verification

- Status: Requires manual review; exploitation was not established
- Reproduction: not_verified
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: Version must be exact/inferred; unknown versions yield no claim
- Known limitations: Vendor backports are not visible remotely
- Exploitation established: no

  - 2026-12-19T23:51:53Z: POTENTIAL -> POTENTIAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: core-update
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: core-update
- HTTP method: Not recorded
- Parameter: Not recorded
- Safe reproduction procedure: Version evidence from multiple sources matched to advisory ranges. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: Core update available. Older branches may still receive security backports; check the vendor release notes.
- Verification outcome: Requires manual review; exploitation was not established
- Reproducibility limitations: Vendor backports are not visible remotely
- Additional evidence required: two independent observations agree


#### Root-cause assessment

- Status: NOT_ESTABLISHED
- Assessment: The underlying implementation root cause was not established by the recorded evidence.
- Note: The finding records the observed condition only. Do not treat this as a confirmed causal analysis.

#### Impact and risk

- Severity: low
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
- Permanent fix: Update WordPress core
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

- `551f4b5499c9` version: detected 6.0.1 (exact); latest 6.5.0
  Source: `api.wordpress.org`  Collected: 2026-12-19T23:51:52Z  SHA-256: `4b87d9220748e452f0b669f1b739725e96b6715c4dddb80b8e13bf8697ea3131`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-CORE-001 reported status 'executed' with 2 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): Core update available. Older branches may still receive security backports; check the vendor release notes.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 1 evidence item(s): version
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
- Asset: `http://127.0.0.1:42303`  Component: `Referrer-Policy`
- CWE: CWE-693, CWE-1021  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: Referrer-Policy header missing
- Verification: directly observable in a single response and repeatable
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Remediation: Add the missing headers at the application or reverse proxy
- Limitations: Headers set only on some routes may be missed

  - Evidence (http_exchange): Referrer-Policy header missing [http://127.0.0.1:42303] sha256=5a7709e6ed63

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `e424763b01a6` http_exchange: Referrer-Policy header missing
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `5a7709e6ed63f599edd1d3b66da34956ec2dd662036106be3eb4c11e1cc60cdc`
  Detail (sealed/redacted): HTTP 200 http://127.0.0.1:42303
server: Apache/2.4.49 (Unix) PHP/7.4.3
date: Sat, 19 Dec 2026 23:51:51 GMT
content-type: text/html; charset=utf-8
content-length: 703
connection: close
x-powered-by: PHP/7.4.3
set-cookie: [REDACTED]; Path=/


#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WEB-HDR-001 reported status 'executed' with 4 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): Referrer-Policy header missing
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 1 evidence item(s): http_exchange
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

### [INFORMATIONAL] XML-RPC endpoint reachable

- Rule: WP-CFG-001  Severity: info  Confidence: medium
- Asset: `http://127.0.0.1:42303`  Component: `/xmlrpc.php`
- CWE: CWE-1188  CVE: -
- First seen: 2026-12-19T23:51:52Z  Last observed: 2026-12-19T23:51:52Z
- Observation: xmlrpc.php responds with the canonical XML-RPC message. Availability alone is not a vulnerability; no authentication was attempted.
- Verification: 
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Remediation: Disable XML-RPC if not required by the site (Jetpack, mobile apps)
- Limitations: Availability alone is not a vulnerability; no authentication is attempted

  - Evidence (http_exchange): GET /xmlrpc.php [http://127.0.0.1:42303/xmlrpc.php] sha256=a705f8cf211b

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
- Endpoint: /xmlrpc.php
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

- Module: wordpress
- Detection method: GET xmlrpc.php and match canonical response
- Assessment mode: READ_ONLY
- Rule version: 1.0
- Detection timestamp: 2026-12-19T23:51:52Z
- Execution status: executed at 2026-12-19T23:51:52Z
- Evidence source: http://127.0.0.1:42303/xmlrpc.php
- Detection rationale: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Test conditions: GET xmlrpc.php and match canonical response

#### Verification

- Status: Informational observation; no vulnerability claim
- Reproduction: not_applicable
- Independent evidence items: 1
- Independent corroboration: 1 independent evidence item(s) recorded
- Verification attempts recorded: 1
- Confidence: medium — Ordinal: high=deterministic or corroborated, medium=single signal, low=indicator only
- False-positive considerations: XML-RPC being reachable is INFORMATIONAL only; it is not treated as a vulnerability.
- Known limitations: Availability alone is not a vulnerability; no authentication is attempted
- Exploitation established: no

  - 2026-12-19T23:51:53Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
- Target component: /xmlrpc.php
- Preconditions: Not recorded
- Required authorization: apex-quality (reference local lab)
- Endpoint or source location: /xmlrpc.php
- HTTP method: GET
- Parameter: Not recorded
- Safe reproduction procedure: GET xmlrpc.php and match canonical response. Recorded detection procedure only; do not repeat it against production without authorization.
- Expected secure behavior: Not recorded
- Actual observed behavior: xmlrpc.php responds with the canonical XML-RPC message. Availability alone is not a vulnerability; no authentication was attempted.
- Verification outcome: Informational observation; no vulnerability claim
- Reproducibility limitations: Availability alone is not a vulnerability; no authentication is attempted
- Additional evidence required: XML-RPC canonical response observed (INFORMATIONAL only)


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
- Permanent fix: Disable XML-RPC if not required by the site (Jetpack, mobile apps)
- Secure example: Not recorded
- Patch: Not recorded
- Fixed version: Not recorded
- Vendor advisory: Not recorded
- Verification after remediation: XML-RPC canonical response observed (INFORMATIONAL only)
- Regression prevention: Not recorded

#### CVE and intelligence

- CVE: None recorded
- Note: No CVE identifier is associated with this finding.


#### Evidence

- `cd57f9c532b2` http_exchange: GET /xmlrpc.php
  Source: `http://127.0.0.1:42303/xmlrpc.php`  Collected: 2026-12-19T23:51:52Z  SHA-256: `a705f8cf211b3877c589c341a06974711b7452dfcb42d2bea2e17eefcbee34a6`
  Detail (sealed/redacted): HTTP 405 http://127.0.0.1:42303/xmlrpc.php
content-type: text/plain

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:52Z): Rule WP-CFG-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:52Z): xmlrpc.php responds with the canonical XML-RPC message. Availability alone is not a vulnerability; no authentication was attempted.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:52Z): 1 evidence item(s): http_exchange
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

### [INFORMATIONAL] WordPress detected

- Rule: WP-DET-001  Severity: info  Confidence: medium
- Asset: `http://127.0.0.1:42303`  Component: `wordpress`
- CWE: -  CVE: -
- First seen: 2026-12-19T23:51:51Z  Last observed: 2026-12-19T23:51:51Z
- Observation: 5 independent signals: generator-meta, asset-paths, rest-discovery-link, rest-index, login-form
- Verification: 
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 5.
- Remediation: Keep WordPress core, plugins and themes updated; no remediation is required for being detected.
- Limitations: Informational inventory item

  - Evidence (note): generator-meta: meta generator names WordPress [http://127.0.0.1:42303] sha256=f3089a45daf6
  - Evidence (note): asset-paths: wp-content/wp-includes asset paths [http://127.0.0.1:42303] sha256=993127363d34
  - Evidence (note): rest-discovery-link: api.w.org link relation [http://127.0.0.1:42303] sha256=5858aa657552
  - Evidence (note): rest-index: REST index lists wp/v2 namespace [http://127.0.0.1:42303] sha256=cdb830a28ff8
  - Evidence (note): login-form: wp-login.php serves the WordPress login form [http://127.0.0.1:42303] sha256=9305cbfdce8a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:51Z
- Execution status: executed at 2026-12-19T23:51:51Z
- Evidence source: http://127.0.0.1:42303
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

  - 2026-12-19T23:51:53Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `479de82daf92` note: generator-meta: meta generator names WordPress
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `f3089a45daf6af84199f5bdfd070bd0013252d983da6f93494add4419ac45dce`
- `3131a7489c7d` note: asset-paths: wp-content/wp-includes asset paths
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `993127363d34387934c146a63cba8f01262c4e685e1172c8cab3303094513c85`
- `53ae620d17c2` note: rest-discovery-link: api.w.org link relation
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `5858aa657552893dffe5556f9b4617b85bc9cbf7dae2cfc2387c21516d4a0826`
- `3871255b5072` note: rest-index: REST index lists wp/v2 namespace
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `cdb830a28ff89d992bf1b0930ad0c73bceeb8b8c08685b9e71663e092664a516`
- `bb3d614f440c` note: login-form: wp-login.php serves the WordPress login form
  Source: `http://127.0.0.1:42303`  Collected: 2026-12-19T23:51:51Z  SHA-256: `9305cbfdce8a44f55b28785a562864145df8d7a3d59fb20e170c4eb4167ee303`

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:51Z): Rule WP-DET-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:51Z): 5 independent signals: generator-meta, asset-paths, rest-discovery-link, rest-index, login-form
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:51Z): 5 evidence item(s): note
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
- Asset: `http://127.0.0.1:42303`  Component: `/apex-gallery/v1/items`
- CWE: -  CVE: -
- First seen: 2026-12-19T23:51:53Z  Last observed: 2026-12-19T23:51:53Z
- Observation: Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.
- Verification: 
- Explanation: INFORMATIONAL: state unchanged. Independent evidence items: 1.
- Remediation: Review permission_callback on custom routes
- Limitations: Cannot determine permission checks remotely

  - Evidence (http_exchange): listed in /wp-json/ index [http://127.0.0.1:42303/wp-json/] sha256=9c807d809b8a

#### Affected component

- Target domain: 127.0.0.1
- IP address: Not recorded
- Application: Not recorded
- URL: http://127.0.0.1:42303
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
- Detection timestamp: 2026-12-19T23:51:53Z
- Execution status: executed at 2026-12-19T23:51:53Z
- Evidence source: http://127.0.0.1:42303/wp-json/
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

  - 2026-12-19T23:51:53Z: INFORMATIONAL -> INFORMATIONAL: state unchanged

#### Reproduction and validation

- Test environment: Target http://127.0.0.1:42303; wordpress profile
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

- `b788ab5fa8af` http_exchange: listed in /wp-json/ index
  Source: `http://127.0.0.1:42303/wp-json/`  Collected: 2026-12-19T23:51:53Z  SHA-256: `9c807d809b8ade7280875712d0f245d8ddd9dcb44c8f95d5ad3ad783b62eee5a`
  Detail (sealed/redacted): methods=['POST']

#### Discovery methodology

1. **Authorization and scope** (OBSERVED, 2026-12-19T23:51:51Z): Mode 5; authorized by apex-quality; reference local lab.
1. **Asset discovery** (OBSERVED, 2026-12-19T23:51:51Z): Asset recorded with discovery source 'http' and confidence 'medium'.
1. **Detection test** (OBSERVED, 2026-12-19T23:51:53Z): Rule WP-REST-001 reported status 'executed' with 1 finding(s).
1. **Observation** (OBSERVED, 2026-12-19T23:51:53Z): Registered custom route with write methods. Remote testing cannot see its permission_callback; review source. Not invoked.
1. **Evidence collection** (OBSERVED, 2026-12-19T23:51:53Z): 1 evidence item(s): http_exchange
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
| WordPress | 6.0.1 | inferred | high |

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
| technologies | 7 |
| api documents | 0 |
| controls | 9 |
| hypotheses | 0 |
| authorization observations | 0 |
| assumptions | 6 |

### Website sitemap

- `/` [observed] —  (source: target, observed: 2026-12-19T23:51:51Z)
- `/wp-content/plugins/apex-demo-gallery/assets/gallery.css` [observed] —  (source: link, observed: 2026-12-19T23:51:51Z)
- `/wp-content/themes/apex-lab-theme/style.css` [observed] —  (source: link, observed: 2026-12-19T23:51:51Z)
- `/wp-includes/css/dist/block-library/style.min.css` [observed] —  (source: link, observed: 2026-12-19T23:51:51Z)

### Endpoint inventory

| Method | URL | Provenance | Sources | Parameters |
|---|---|---|---|---|
| GET | `http://127.0.0.1:42303/` | observed | crawler | - |
| REST | `http://127.0.0.1:42303/apex-gallery/v1/export` | observed | wordpress-rest | - |
| REST | `http://127.0.0.1:42303/apex-gallery/v1/items` | observed | wordpress-rest | - |
| GET | `http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=1.2.0` | observed | crawler | ver |
| GET | `http://127.0.0.1:42303/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0` | observed | crawler | ver |
| GET | `http://127.0.0.1:42303/wp-includes/css/dist/block-library/style.min.css?ver=6.0.1` | observed | crawler | ver |

### Application architecture graph

34 node(s), 34 edge(s). Edges labelled inferred were derived from references and were not executed.

```mermaid
graph LR
  nmap_c9806953dcbf89["127.0.0.1:42303"]
  nmap_7c38bb72c7dc21["/"]
  nmap_7df3e07a99610c["/wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_d5fce262402a78["/wp-content/themes/apex-lab-theme/style.css"]
  nmap_a8e656301c6f6f["/wp-includes/css/dist/block-library/style.min.css"]
  nmap_f287e0338e9cc1["/wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_5702d6cc3dddee["/wp-content/plugins/apex-demo-gallery/assets/gallery.js"]
  nmap_a00399172f34e2["/wp-content/plugins/stray-plugin/one.js"]
  nmap_56f23747a8a90a["/wp-content/themes/apex-lab-theme/style.css"]
  nmap_d5e779ebf86cd9["/wp-includes/css/dist/block-library/style.min.css"]
  nmap_b3a86456aa9f17["/wp-includes/js/wp-embed.min.js"]
  nmap_3637bfd622e6c5["/wp-includes/js/wp-util.min.js"]
  nmap_bc98a3b1594881["GET /"]
  nmap_7e070c9e92a44b["REST /apex-gallery/v1/export"]
  nmap_c21ffea0ee99f1["REST /apex-gallery/v1/items"]
  nmap_975325239e1f02["GET /wp-content/plugins/apex-demo-gallery/assets/gallery.css"]
  nmap_1c8b72929fa729["GET /wp-content/themes/apex-lab-theme/style.css"]
  nmap_d342fa96526c62["GET /wp-includes/css/dist/block-library/style.min.css"]
  nmap_dd1bc62b8f8008["Apache HTTP Server 2.4.49"]
  nmap_b68cda988f6082["PHP 7.4.3"]
  nmap_a2f132744f5073["WordPress 6.0.1"]
  nmap_623184bdc6d5e9["core: WordPress 6.0.1"]
  nmap_4a6e59a964c4b8["plugin: apex-demo-gallery 1.2.0"]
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
  nmap_c9806953dcbf89 -->|contains_page| nmap_7c38bb72c7dc21
  nmap_c9806953dcbf89 -->|contains_page| nmap_7df3e07a99610c
  nmap_c9806953dcbf89 -->|contains_page| nmap_d5fce262402a78
  nmap_c9806953dcbf89 -->|contains_page| nmap_a8e656301c6f6f
  nmap_7c38bb72c7dc21 -->|navigates_to| nmap_7df3e07a99610c
  nmap_7c38bb72c7dc21 -->|navigates_to| nmap_d5fce262402a78
  nmap_7c38bb72c7dc21 -->|navigates_to| nmap_a8e656301c6f6f
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_f287e0338e9cc1
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_5702d6cc3dddee
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_a00399172f34e2
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_56f23747a8a90a
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_d5e779ebf86cd9
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_b3a86456aa9f17
  nmap_7c38bb72c7dc21 -->|loads_resource| nmap_3637bfd622e6c5
  nmap_7c38bb72c7dc21 -->|requests_endpoint| nmap_bc98a3b1594881
  nmap_7df3e07a99610c -->|requests_endpoint| nmap_975325239e1f02
  nmap_d5fce262402a78 -->|requests_endpoint| nmap_1c8b72929fa729
  nmap_a8e656301c6f6f -->|requests_endpoint| nmap_d342fa96526c62
  nmap_c9806953dcbf89 -->|uses_technology| nmap_dd1bc62b8f8008
  nmap_c9806953dcbf89 -->|uses_technology| nmap_b68cda988f6082
  nmap_c9806953dcbf89 -->|uses_technology| nmap_a2f132744f5073
  nmap_c9806953dcbf89 -->|runs_component| nmap_623184bdc6d5e9
  nmap_c9806953dcbf89 -->|runs_component| nmap_4a6e59a964c4b8
  nmap_c9806953dcbf89 -->|runs_component| nmap_3bcd67fc0d4944
  nmap_c9806953dcbf89 -->|runs_component| nmap_4e88dcfe74dc8e
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_b8dda3e3416b37
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_12807956082417
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_c0ad9c26c5d1bb
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_6b6e3e0ffd29d9
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_6043a38849f294
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_12134c9b797214
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_d16228487b2710
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_2e4c1100ee12bc
  nmap_c9806953dcbf89 -->|has_control_observation| nmap_8d3b9fe2100b47
```

### Red Team Intelligence Graph

| Path | Start | Status | Hypotheses |
|---|---|---|---|
| PATH-001 | `http://127.0.0.1:42303/` | observed | - |
| PATH-002 | `http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=1.2.0` | observed | - |
| PATH-003 | `http://127.0.0.1:42303/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0` | observed | - |
| PATH-004 | `http://127.0.0.1:42303/wp-includes/css/dist/block-library/style.min.css?ver=6.0.1` | observed | - |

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
| CSRF token or equivalent protection | not_applicable | yes | no | No POST forms were observed in crawled markup. |
| Cookie transport and script-access attributes | some_attributes_missing | yes | no | Secure/HttpOnly/SameSite presence was read from Set-Cookie attributes. Cookie value secrecy and session behaviour were not tested. Observed gaps: sessionid on http://127.0.0.1:42303/, sessionid on http://127.0.0.1:42303/wp-content/plugins/apex-demo-gallery/assets/gallery.css?ver=1.2.0, sessionid on http://127.0.0.1:42303/wp-content/themes/apex-lab-theme/style.css?ver=1.0.0, sessionid on http://127.0.0.1:42303/wp-includes/css/dist/block-library/style.min.css?ver=6.0.1. |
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
| web | 31 | 31 | 8 | 6 | 17 | 32.0% |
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
