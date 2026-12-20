# Security audit report: research engine

Version 0.5.1. This is an internal self-assessment of the code added in the 0.5.1 release. It is not an independent third-party audit and does not certify the platform.

## Scope

Reviewed:

- `apex/research/semantic/` (IR, engine, Python/PHP/JavaScript/brace adapters)
- `apex/research/wp_research.py`
- `apex/research/runner.py`, `models.py`, `hypotheses.py`
- `apex/research/fuzzing/` (base, adapters, discovery, crash, orchestrator)
- `apex/research/property.py`
- `apex/research/disclosure.py`
- `apex/research/persistence.py`
- `apex/migrations/0004_research.sql`
- research additions to `apex/catalogue.py`, `apex/core/findings.py`, `apex/store.py`, `apex/scanner.py`, `apex/cli.py`, `apex/api/app.py`, dashboard files
- `tests/test_research.py`, `tests/test_research_lab.py`

Out of scope: the pre-existing platform modules, third-party fuzzers, the operating system kernel, and any deployment infrastructure.

## Method

- Manual review of every new module, focusing on command execution, path handling, SQL construction, authorization, disclosure gates and data exposure.
- Trace of every subprocess launch and every database write.
- Negative-path tests for unsafe fuzzing inputs, disclosure gates, CVE assignment and API behaviour.
- Full regression suite run after the review.

## Summary

No critical or high-severity vulnerability was identified in the new code. Five low or informational observations remain, largely inherent to running local research tooling and to the platform's existing optional authentication model.

## Controls verified

### Command execution

- Fuzzers are launched with an argument list and `shell=False`; no user string is passed through a shell.
- The target must be an existing local path. URLs, missing paths and `/proc` are rejected.
- Time is bounded to 1–900 seconds and address space to 64–16384 MB.
- The child runs in a new session with a clean environment and resource limits; `unshare --net` is used when available.
- The CLI requires an explicit `--i-am-authorized` attestation before any fuzz run.
- No research module makes outbound HTTP requests.

### Filesystem

- Static analysis reads operator-supplied paths only.
- Fuzz artifacts and regressions are written under the operator-selected working directory.
- The API accepts no filesystem paths and starts no research execution.
- Report and artifact paths are not derived from remote input.

### Database

- New persistence uses bound parameters for all values, including `scan_id`, `limit` and record identifiers.
- Table and column names interpolated into SQL are internal constants, not user input.
- Migration `0004_research.sql` creates new tables without altering existing ones.
- Candidate writes use the existing checkpoint transaction path.

### Authorization and disclosure

- Research findings can never become `CONFIRMED` through `verify()`.
- `RESEARCH_VALIDATED` requires an explicit research-validation policy, review and independent evidence.
- Disclosure drafting requires a reproduced outcome, complete reproduction, assessed novelty, at least 80% report completeness and a vendor contact.
- Contact and publication approvals are separate, attributed and require a rationale.
- State transitions follow an explicit graph; illegal jumps are rejected.
- CVE identifiers are accepted only in `CVE-YYYY-NNNN` form, only from the `REQUESTED` state, and only with an assigning authority and evidence.
- Nothing in the code sends email, publishes content or submits CVE requests.

### API

- Research endpoints are read-only and use the same dependency and optional bearer token as the rest of the API.
- No endpoint starts a scan, fuzz run, property test or disclosure action.
- SQL in the property endpoint is parameterised.
- Errors return 404 for unknown fuzz runs rather than leaking records.

### Data handling

- Evidence records use the existing hashing and redaction path.
- Crash artifacts store a SHA-256, size, path and truncated stack.
- Metrics never label candidates as confirmed vulnerabilities.

## Observations

### 1. Fuzz isolation is resource-limited, not a security sandbox — Low

`run_isolated` applies `RLIMIT_AS`, a new session, a clean environment and an optional network namespace. It does not use seccomp, cgroups or a container. A malicious local target could still consume CPU until the wall-clock timeout, create files in the working directory, or exploit a kernel bug.

Recommendation: run untrusted harnesses inside a disposable container or VM with no network and a read-only source mount. Treat the current controls as guardrails for authorized local targets, not as hostile-code containment.

### 2. Disclosure records contain contact details and reproduction evidence in plaintext — Low

`disclosure_records` stores vendor contact information, summaries and reproduction details in the same SQLite database as scans. There is no field-level encryption.

Recommendation: protect the database file with filesystem permissions and disk encryption; restrict access to disclosure records; consider encrypting contact fields in a future migration. Do not store secrets or unnecessary personal data in reproduction notes.

### 3. Research API exposes candidate detail to any API client — Informational

The research endpoints return candidate hypotheses, file paths, snippets and data-flow information. They are protected only by the platform's optional shared bearer token, and there is no role-based access control.

Recommendation: enable the API token, bind the API to localhost or a trusted network, and add RBAC before exposing research data to multiple users.

### 4. Static hypotheses can be wrong — Informational

The engine reports hypotheses, including false positives. This is a detection-quality issue rather than a security vulnerability, but acting on an unverified hypothesis can waste effort or cause unnecessary disclosure.

Recommendation: keep the candidate/validated distinction, require independent reproduction before disclosure, and do not treat candidate counts as confirmed vulnerabilities. This is enforced in code and reflected in metrics.

### 5. Fuzzer output parsing is best-effort — Informational

Crash classification and stack extraction depend on framework output formats. A malformed or unexpected output could misclassify a crash or omit a stack trace. It cannot promote a crash to a vulnerability because no such path exists.

Recommendation: review crash artifacts manually before drawing security conclusions.

## Residual risks

- The platform's API authentication remains optional, as in 0.4.0. Research endpoints inherit that model.
- SQLite is the tested backend. The PostgreSQL upsert branch has not been exercised.
- Third-party fuzzers are trusted binaries; their own vulnerabilities are out of scope.
- Static analysers parse untrusted source. Parser crashes are handled as errors, but pathological inputs could still consume CPU or memory. Analysis is bounded by file discovery limits, not by a per-file parser timeout.
- No independent penetration test or code audit has been performed.

## Verification

- `tests/test_research.py`: semantic flow, gates, fuzzing safety, crash triage, property testing, persistence, API.
- `tests/test_research_lab.py`: paired vulnerable/clean fixtures and CLI output.
- Full suite: 289 passed, 7 skipped on the recorded run.
- No test contacts a remote target; fuzz tests that need an absent framework assert the honest unavailable path instead.

## Conclusion

The new research code follows the platform's existing safety model: local-only analysis, no automated exploitation, no automatic disclosure, no CVE invention, and no path from a hypothesis to a confirmed finding without human review and independent evidence. The remaining risks are deployment and isolation concerns that should be addressed by the operator's environment.
