# Methodology

## Finding states

- CONFIRMED: the rule's own criteria were met by evidence APEX collected itself (for example a header is absent in a repeatable response, or two unrelated origins were reflected with credentials). It does not mean exploited.
- POTENTIAL: an indicator exists but cannot prove the weakness (SQL error text, reflected or stored input without browser execution, an affected-version correlation, DOM sink near a URL source, any static-analysis result, a dangling-CNAME heuristic).
- INFORMATIONAL: a fact worth recording that is not a weakness by itself (XML-RPC reachable, custom REST route that accepts POST).

`verify()` can only downgrade. Static analysis (PHP, Python, IaC-based inference) is never allowed to confirm exploitability. A CONFIRMED finding without evidence is downgraded. Since 0.6.1 a central quality gate also downgrades a confirmed finding that relies on a declared non-confirming evidence shape, fails its policy's evidence-diversity requirement, has a dirty benign control, has an unstable baseline for a differential injection/exposure/XXE claim, or relies on path existence under soft-404 behaviour. The gate records why. Its checks are deterministic, not calibrated probabilities.

## Confidence versus severity

Severity describes impact if the issue is real. Confidence describes how well the evidence supports the observation. They are stored separately and neither is derived from the other. A critical-severity item can have low confidence.

## Version-based findings

Version evidence needs at least two independent signal kinds to be labelled exact; one signal is inferred; conflicting signals are uncertain and produce no advisory match. A version inside an advisory range is reported only as a version-range correlation with a `version-only` tag and `POTENTIAL` state. It is a statement about version data, not about exploitability or configuration applicability, and it ignores vendor back-ports. Open-ended ranges yield the same potential verdict. A plugin or theme referenced once is recorded as referenced, not installed.

## Missing intelligence

If a provider is unavailable, disabled, rate limited or unauthorized, the correlation is marked incomplete and the report says so. Absence of matches is never presented as safety.

## Safe verification

Reflection tests use harmless canary strings and never establish script execution without browser evidence. SQL tests take repeated baseline samples, send a benign control and repeated quote probes, then look for a database error differential; nothing is extracted and the result remains potential. Redirect tests check the Location header only. Sensitive-file checks use HEAD plus a one-byte Range request, compare against a soft-404 baseline, and never store body content. CORS needs two unrelated probe origins to be reflected with credentials. No user enumeration, no login attempts, no brute force.

## Coverage

Coverage per domain = executed / (executed + failed + blocked + skipped + not run). Not-applicable tests are excluded from the denominator; unimplemented tests are excluded from coverage but are listed separately as gaps and counted in the registered total. Zero findings in a domain is reported as "no findings from executed tests".

## Risk prioritisation

`core/risk.py` produces a P1 to P5 priority with the reasons listed. It uses severity, CVSS, KEV (unknown stays unknown), EPSS, state, confidence, exposure and authentication. It is a triage aid, not a score of exploitability.

## Lab evaluation

`apex/quality.py` holds hand-labelled expectations per lab target and rule. Metrics are presence-based per target and rule. The fixtures were also used while developing the rules, so the reported perfect scores are regression checks, not independent accuracy estimates. Since 0.6.1 `quality.py` also exposes instance-level helpers for hand-labelled components, but no independent instance-labelled corpus was built, so no instance-level precision or recall is claimed.

## Analyst review and detection quality

Analyst reviews are append-only, instance-scoped dispositions. They do not change verification state or evidence and cannot suppress a rule globally. Every verified finding carries a `detection_quality` record with evidence counts, independence, kinds, sources, checks and limitations. A quality status of `pass`, `limited` or `downgraded` is a rule-based assessment, not a probability. See `DETECTION_QUALITY.md`.

## Active, service and Nuclei checks (0.4.0)
- Active web checks use differentials with random canaries (a response must change in a way that the baseline and a control request do not), never payloads that read or modify data. Pattern-only signals (NoSQL, LDAP, XPath, traversal, prototype pollution, SSRF, upload, DOM XSS, postMessage) stay POTENTIAL. Checks that execute an expression or emulate attack traffic (command injection, smuggling, stored XSS) require LAB_ONLY.
- Authorization checks (BOLA, BFLA, data exposure) only use identities the operator supplies, compare an owner response with a non-owner response and a control for a non-existent object, and never store token values or sensitive-field values.
- Service probes send the minimum protocol exchange needed to learn whether authentication is enforced and discard any data returned.
- Artifact reviewers read supplied files only; a missing advisory source is reported, never treated as a clean result.
- Nuclei results are third-party template matches; see NUCLEI.md for the confirmation rule.
