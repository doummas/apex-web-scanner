# Detection quality and verification (APEX 0.6.1)

This document records what the 0.6.1 detection-accuracy work actually changed, how it was tested, and what remains unimplemented. It is an engineering record, not a claim that APEX has zero false positives or calibrated confidence.

## What was added

- A central detection-quality gate in `core/findings.py`, applied by `verify()` to every finding.
- A bounded response-baseline module, `core/baseline.py`, used by differential checks.
- Append-only analyst review dispositions, stored per finding instance.
- Instance-level evaluation helpers in `quality.py`, separate from the existing rule-presence harness.
- Progressive scan profiles (`quick`, `standard`, `deep`) that select existing modules only.
- Report fields for `verification.detection_quality` and `verification.review_disposition`.

No separate scanner, reporting application or parallel detection engine was created.

## Audit method and coverage

The registry was inventoried programmatically. At the time of this work it contains 143 rules: 78 declare that they may reach `CONFIRMED`; 65 cannot confirm under their policy. The inventory covers every registered rule's declared policy, but reading a policy is not the same as semantically auditing its detector.

Manual evidence review concentrated on detector families where the directive identifies a specific over-claiming risk:

| Family | Rules reviewed |
|---|---|
| Reflected and stored input | `WEB-XSS-001`, `WEB-SXSS-001` |
| Error-based injection signals | `WEB-SQLI-001`, `WEB-NOSQL-001`, `WEB-LDAP-001`, `WEB-XPATH-001` |
| Header and parser behaviour | `WEB-HOST-001`, `WEB-XXE-001`, `WEB-CORS-001` |
| Version correlation | `WP-CORE-001`, `WP-PLG-001`, `WP-THM-001` |

This is not a complete semantic audit of all 143 rules. Rules outside these families retain their previous behaviour unless the central gate catches a declared non-confirming evidence shape. That residual gap is stated again under "Not implemented".

## Central detection-quality gate

`verify()` now builds a `DetectionQuality` record for every finding, including findings that never reach confirmation. The gate can only lower a state; it cannot raise one and it cannot create a finding.

The gate records:

- total and independent evidence counts, evidence kinds and distinct sources;
- correlated evidence where multiple items share an independence key;
- policy requirements for independent evidence and evidence-kind diversity;
- baseline stability, benign-control results, intermediary/WAF signals and soft-404 context when a detector supplies them;
- the original and effective state, whether a downgrade occurred, and why.

A `CONFIRMED` finding is downgraded to `POTENTIAL` when any of the following is true:

1. It carries a tag describing evidence that cannot establish exploitation: reflection-only, version-only, error-signature, internal-entity-only, stored-HTML-only, parameter-name-only, serialized-signature, static-pattern or header-reflection.
2. It does not meet its policy's minimum number of evidence kinds.
3. A benign control reproduced the tested signal.
4. Its baseline was unstable for an injection, exposure or XXE finding.
5. It relies on path existence while the target exhibits soft-404 behaviour.

The quality status is `pass`, `limited` or `downgraded`. These are deterministic rule checks. They are not probabilities and must not be read as calibrated confidence.

## Rule corrections

| Rule | Previous risk | Current behaviour |
|---|---|---|
| `WEB-XSS-001` | Reflected input could be treated as cross-site scripting. | Always `POTENTIAL` with a `reflection-only` tag. The observation states that HTML injection is possible but no browser execution was performed. |
| `WEB-SQLI-001` | A database-looking error could confirm injection. | Takes repeated baseline samples, sends a benign control and repeated quote probes. Reports `POTENTIAL` with `error-signature`, baseline/control context and an explicit limitation. Repeated probes share one independence key. |
| `WEB-CORS-001` | One reflected origin or duplicate reporting could overstate the result. | Requires two distinct probe origins reflected with credentials for confirmation. Adds a no-Origin control. A single reflected origin is `POTENTIAL`/medium. |
| `WEB-HOST-001` | Header reflection could be described as cache or password-reset poisoning. | Header reflection is `POTENTIAL` with `header-reflection`; body reflection is informational. No poisoning claim is made. |
| `WEB-XXE-001` | Internal entity expansion could be described as file disclosure or SSRF. | Internal entity expansion is `POTENTIAL` with `internal-entity-only`. No external entity, file or SSRF retrieval is attempted. |
| `WEB-SXSS-001` | Stored raw HTML could be treated as executed script. | Stored HTML is `POTENTIAL` with `stored-html-only`; no browser execution is claimed. |
| `WEB-NOSQL-001`, `WEB-LDAP-001`, `WEB-XPATH-001` | A single error differential could be treated as injection. | Use a two-sample baseline and a benign control. Results carry `error-signature` and quality context; the differential is recorded as limited evidence. |
| `WP-CORE-001`, `WP-PLG-001`, `WP-THM-001` | An affected version range could be presented as a confirmed vulnerability. | Version-range matches are always `POTENTIAL` with `version-only`, regardless of exact version match. The observation states that exploitability and configuration applicability were not tested. No CVE is invented. |

The CORS change still reaches `CONFIRMED`/high when two distinct origins are reflected with credentials, which is directly observable behaviour rather than an inference from a parameter name.

## Response baselines

`core/baseline.py` captures one to three samples and compares:

- normalised response bodies, with UUIDs, timestamps, nonce/token attributes, long hex strings and long numbers replaced;
- status codes and content families;
- stability across samples;
- visible CDN/WAF intermediary signals;
- authentication redirects and similar path shapes.

Normalisation is only for comparison. It never rewrites retained evidence. A baseline can weaken a conclusion by recording instability or interference; it does not decide that a vulnerability exists.

## Analyst review

Reviews are append-only records in `finding_reviews`. A review:

- is scoped to one finding instance only, and rejects a `global` scope;
- requires a reviewer, a known disposition and a short reason;
- records an audit event with `state_unchanged: true`;
- updates the finding's `review_disposition` but never changes its verification state, evidence or severity;
- does not suppress the rule globally or remove the finding from reports.

Dispositions are `open`, `accepted`, `rejected`, `needs_more_evidence`, `duplicate` and `risk_accepted`.

## Confidence and severity

Confidence remains a separate ordinal field from severity. The gate adds a `confidence_basis` list to each quality record and explicitly notes that ordinal confidence is not a calibrated probability. No empirical calibration was performed, so no numeric probability is reported.

## Profiles and request bounds

`quick`, `standard` and `deep` are aliases over existing modules:

- `quick`: DNS, HTTP, TLS, crawl and web checks, with a 10-page crawl cap.
- `standard`: adds JavaScript and API checks, with a 40-page crawl cap.
- `deep`: adds ports, active web checks, API authorization, live services and WordPress, with an 80-page crawl cap.

All existing scope, rate, concurrency, request-budget and emergency-stop controls still apply. The profiles do not add new detection modules or relax authorization.

## Measured results

- Full test suite: recorded in the release notes for this version.
- `apex quality` lab harness: TP=116, FP=0, FN=0, precision 1.0, recall 1.0. This is rule-presence accuracy over hand-written lab fixtures that were developed alongside the rules. It is a regression check, not real-world precision or recall.
- Instance-level helpers exist, but no independent instance-labelled corpus was built. No instance-level precision or recall is claimed.
- The quality gate's downgrade paths are covered by `tests/test_detection_quality.py`; the review workflow and report fields are covered by `tests/test_source_db_api.py`.

## Not implemented in 0.6.1

The following parts of the directive were not implemented, and APEX does not claim them:

- Playwright or any JavaScript-rendering browser execution for XSS or DOM verification. XSS and stored-XSS findings remain potential without browser execution.
- A semantic audit of every one of the 143 registered rules. The policy inventory is complete; manual detector review is not.
- New deep recon, crawler, API-discovery, WordPress or source-analysis engines. `deep` is a bounded profile over existing modules, not a new analysis capability.
- Holdout or independently labelled benchmarking, mutation-based false-negative measurement, and real-world precision/recall estimates.
- Empirical confidence calibration. Confidence labels remain ordinal.
- Systematic false-negative reduction across all rule families. Only the reviewed families received targeted changes.
- A dashboard workflow for analyst reviews. Reviews are available through the API and persistence layer only.
- Automatic global suppression from analyst feedback. This was deliberately not implemented.
- Any exploitation, credential attack, persistence, evasion, denial of service, data extraction or automatic disclosure. Those remain out of scope by design.

A perfect or zero-false-positive result is not claimed. A zero-false-positive guarantee is not possible, and the lab numbers above describe only the lab.
