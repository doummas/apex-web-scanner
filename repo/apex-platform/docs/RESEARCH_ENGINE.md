# Research engine

Version 0.5.1 adds the Module 39 research engine to the existing APEX platform. It is an integrated capability, not a second product: hypotheses are produced by the same scanner, stored in the same database, verified by the same policy engine, and shown by the same API and dashboard as every other APEX result.

Nothing in this subsystem contacts a remote target. Static analysis and dynamic testing operate on authorized local source, local harnesses and isolated processes. The engine does not exploit findings, publish disclosures, or assign CVE identifiers.

![Research engine architecture](diagrams/research-engine.svg)

## What the engine does

1. Reads authorized local source with language-specific adapters.
2. Builds an intermediate representation of functions, parameters, sources, assignments, calls, sanitizers, sinks and trust boundaries.
3. Runs an interprocedural taint simulation with function summaries, including taint returned from helpers.
4. Correlates WordPress hooks, request handlers, capability checks, nonces and `$wpdb` usage.
5. Optionally runs installed fuzzers, declared property tests and differential tests against local targets under resource limits.
6. Converts evidence into a structured hypothesis with CWE mapping, reachability, trust boundary, data-flow path and missing-verification information.
7. Classifies the candidate against known advisories and records the outcome. A candidate is never labelled a confirmed vulnerability automatically.
8. Sends the finding through the existing verification policy, persistence, API and dashboard.
9. Keeps disclosure and CVE records behind explicit human approval gates.

## Static analysis

### Semantic adapters

| Language | Adapter | Method | Notes |
|---|---|---|---|
| Python | `semantic/py_adapter.py` | Python `ast` | Functions, decorators, routes, request sources, SQL/exec/deserialization/SSRF/file/HTML sinks, sanitizers, return-flow summaries |
| PHP | `semantic/php_adapter.py` | Tokenizer and structured parser | Functions, `$_GET`/`$_POST`/`$_REQUEST`, WordPress sanitizers, `$wpdb`, SQL/HTML/exec/file/include/deserialization sinks |
| JavaScript/TypeScript | `semantic/js_adapter.py` | Brace-structured parser | Named functions, Express-style handlers, `req.query`/`req.body` sources, `exec`, `eval`, SQL, HTML, file, redirect and SSRF sinks |
| Java, Go, Rust, C, C++ | `semantic/brace_adapter.py` | Brace-structured heuristic profiles | Approximate extraction; results are marked heuristic |

Adapters can be registered through `semantic/adapters.py`, so additional languages do not require changes to the engine.

### Data-flow model

- A source introduces taint in every security context (SQL, HTML, command execution, file, deserialization, SSRF, redirect, include, LDAP).
- Assignments propagate taint and record a provenance point with file, line, function and expression.
- Sanitizers remove only the contexts they actually neutralise. For example, `html.escape` clears HTML but not SQL or command execution.
- Calls into analysed functions use per-function summaries. Parameters that reach a sink are recorded, and returned taint is spliced into the caller's path. This is what makes `view -> helper -> sink` visible.
- Sinks record the sink expression relevant to the context. For SQL, only the query text is inspected: a constant query with bound parameters is not a flow, while interpolation, concatenation or an f-string is.
- Reachability is set when a function has a recognised entry point (route decorator, Express handler, WordPress hook or handler). Flows without a trust boundary stay reachable=false and carry a note that exploitability is unproven.
- Authentication checks, nonce checks and capability checks are collected as context, not treated as proof of safety.

### Output

A flow becomes a `ResearchCandidate` with:

- rule id (`RES-SEM-001` or `RES-WP-001`)
- title, language, component, file, line and function
- context and sink
- trust boundary and reachability
- ordered data-flow path
- CWE and OWASP mapping
- potential impact
- evidence and missing-verification notes
- heuristic flag where the parser is approximate

Candidates are written to `research_candidates` and also emitted as findings with state `RESEARCH_CANDIDATE`. The existing `verify()` policy can move a candidate to `RESEARCH_VALIDATED` only when the rule allows research validation and independent evidence is present; it can never move a research finding to `CONFIRMED`.

## WordPress research

`research/wp_research.py` extends the existing WordPress engine rather than replacing it. It analyses authorized plugin, theme and custom PHP source and correlates:

- hooks, AJAX handlers, `admin-post` handlers, REST permission callbacks and shortcodes
- capability checks (`current_user_can` and related)
- nonce creation and verification
- multisite switches and network-level checks
- `$wpdb` queries with and without `prepare()`
- output escaping (`esc_html`, `esc_attr`, `esc_url`, `wp_kses` and related)
- file operations, includes and unsafe deserialization
- WooCommerce object access patterns

The engine records handler entry points per function so that a flow can be tied to the correct callback. A nonce is never treated as authorization. A missing capability check is reported as a hypothesis, not a confirmed privilege-escalation vulnerability.

## Fuzzing

`research/fuzzing/` provides one orchestrator with independent adapters:

- AFL++
- libFuzzer
- Atheris
- Jazzer
- Jazzer.js

Adapter availability is checked at runtime with `shutil.which` or module discovery. If a framework is absent, the run reports `available=false` with a reason and exits non-zero; it does not pretend to have fuzzed. libFuzzer rejects source files and directories, accepting only an executable harness.

Safety controls:

- target must be a local existing path; URLs and `/proc` are rejected
- time budget is limited to 1–900 seconds
- address-space limit is limited to 64–16384 MB
- the child runs in a new session with a clean environment, resource limits and, where available, `unshare --net`
- no shell is involved in launching the fuzzer
- only authorized local targets are accepted; the CLI requires `--i-am-authorized`

Crash handling:

- crashes are deduplicated by normalised stack/exit signature
- reproducible inputs are minimised by delta debugging, bounded to five cases
- a crash is classified as likely memory safety, assertion/panic, timeout/resource or unknown
- security relevance is reported as candidate, unlikely or unknown
- a generated pytest regression test preserves the input
- a crash is never converted into a vulnerability automatically

## Property and differential testing

`research/property.py` supports four property kinds:

- `no_crash`: the target must not crash on generated inputs
- `no_exception`: the target must not raise
- `invariant`: a declared boolean invariant must hold
- `differential`: two local implementations must agree on observable output

Execution is deterministic for a given seed, runs in an isolated worker subprocess with a timeout, and records the falsifying input and seed. Differential results describe a behavioural difference, not a vulnerability.

## Classification and novelty

Outcomes are:

- ordinary software bug
- potential security weakness
- reproducible security vulnerability
- previously known vulnerability
- potential novel vulnerability
- confirmed novel vulnerability after appropriate review

Novelty is assessed against an operator-supplied local advisory file. If no advisory data is supplied, novelty stays `unassessed`; the engine does not guess. A candidate with no advisory match is `no_matching_advisory_found`, which is not the same as proof of novelty.

CWE and OWASP mappings come from the rule catalogue. Existing CVE identifiers are only matched from supplied advisory records. APEX never generates CVE identifiers.

## Verification and findings

The research rules use policies that cannot confirm:

- `RES-SEM-001`: static analysis alone never confirms
- `RES-WP-001`: static analysis alone never confirms
- `RES-FUZZ-001`: a crash is never confirmation
- `RES-PROP-001`, `RES-DIFF-001`: heuristic, manual or laboratory verification required
- `RES-CLASS-001`, `RES-DISC-001`, `RES-CVE-001`, `RES-METRIC-001`: record-keeping rules that never confirm

`verify()` enforces two additional guards:

1. A research finding can never become `CONFIRMED`, even when the rule policy allows confirmation.
2. `RESEARCH_VALIDATED` requires `allows_research_validation`, an explicit review and at least the rule's minimum independent evidence. Otherwise the state is downgraded.

## Responsible disclosure and CVE records

`research/disclosure.py` implements a state machine:

`draft -> ready_for_review -> approved_to_contact -> vendor_contacted -> vendor_responded -> fix_coordinated -> public_disclosure_approved -> published -> closed`, with `withdrawn` available before publication.

Drafting a disclosure requires:

- a reproduced outcome (`reproducible`, `potential_novel` or `confirmed_novel`)
- a complete reproduction record (method, observed result, input hash, performer)
- assessed novelty
- at least 80% report completeness
- vendor and security contact

Contact and publication require separately recorded approvals with an approver and rationale. Nothing is sent, published or scheduled by APEX. The record is a private report draft that an operator can export and handle through the vendor's process.

CVE records distinguish a request from an assignment:

- `request_cve` creates a `REQUESTED` record with no identifier
- `assign_cve` accepts an identifier only if it matches `CVE-YYYY-NNNN`, comes with the assigning authority and evidence of assignment
- malformed identifiers and missing attribution are rejected
- APEX does not submit requests or assign identifiers

## Metrics

`research_metrics()` reports counts by outcome, reachability, reproduction and disclosure state, plus fuzz runs, crashes, regression tests and report completeness. It deliberately has no "confirmed vulnerabilities" metric: candidate counts are always labelled as candidates.

## Integration

| Surface | Integration |
|---|---|
| Scanner | profile `research` and module `research`; `source` module can run research with `enable_research` |
| Orchestration | the existing `ScanContext`, scope, budgets and checkpointing are reused |
| Findings | states `RESEARCH_CANDIDATE` and `RESEARCH_VALIDATED`; no new finding store |
| Database | migration `0004_research.sql`, same database as scans |
| CLI | `apex research`, `apex fuzz`, `apex property-test`, `apex disclosure`, `apex sast --research` |
| API | read-only research endpoints (no execution endpoints) |
| Dashboard | Research view and research states in the findings filter |
| Reporting | research findings use the existing report renderers |

### CLI

```
apex research PATH... [--component NAME] [--version V] [--advisory-file FILE]
                      [--wordpress/--no-wordpress] [--db DB] [--json]
apex fuzz TARGET --i-am-authorized [--adapter NAME] [--seconds N] [--memory-mb N]
                  [--corpus DIR] [--out DIR] [--minimize/--no-minimize]
                  [--regressions] [--discover] [--db DB]
apex property-test SPEC.json [--workdir DIR] [--json] [--db DB]
apex disclosure [list|metrics] [--db DB]
apex sast PATH --research
```

### API

Read-only endpoints, behind the same optional bearer token as the rest of the API:

- `GET /api/research/candidates`
- `GET /api/research/metrics`
- `GET /api/research/adapters`
- `GET /api/research/fuzz-runs`
- `GET /api/research/fuzz-runs/{id}`
- `GET /api/research/properties`
- `GET /api/research/disclosures`
- `GET /api/research/cve-records`

There are no endpoints that start a scan, fuzz run or disclosure action. Execution stays with the operator on the machine that owns the source.

## Data model

Migration `0004_research.sql` adds:

- `research_candidates`
- `fuzz_runs`
- `fuzz_crashes`
- `regression_tests`
- `disclosure_records`
- `cve_records`
- `property_results`

All tables use the existing database and migration runner.

## Laboratory validation

Fixtures live in `apex/lab/fixtures/research/`:

| Fixture | Purpose | Expected |
|---|---|---|
| `vuln/app.py` | Flask SQL interpolation and `os.popen` | SQL and command-execution candidates |
| `vuln/app.js` | Express handler with `exec` concatenation | command-execution candidate |
| `vuln/search.php` | WordPress `$wpdb` interpolation and unescaped output | WordPress SQL and HTML candidates |
| `clean/app.py` | parameterised query and numeric cast | no candidates |
| `clean/app.js` | numeric coercion only | no candidates |
| `clean/search.php` | `prepare()`, `sanitize_text_field`, `esc_html` | no candidates |

The paired fixtures are covered by `tests/test_research_lab.py`. They are small, hand-written and local; they demonstrate pipeline behaviour, not real-world accuracy.

## Limits

- Parsers for Java, Go, Rust, C and C++ are heuristic brace profiles, not full AST analyses.
- The JavaScript parser does not model inline arrow callbacks passed directly to `app.get(...)`; named handlers are supported. Dynamic dispatch, prototype pollution and reflective calls are not modelled.
- Python taint starts at recognised request sources and function parameters only in interprocedural summaries; arbitrary framework configuration is not inferred.
- The PHP adapter is token-based and does not execute PHP or resolve includes at runtime.
- Static flows can be false positives and false negatives. Every one is a hypothesis until independently reproduced.
- Fuzzing requires the external framework to be installed. No fuzzer is bundled.
- Property and differential testing only run properties supplied by the operator.
- The disclosure module records and drafts; it does not contact vendors, publish reports or submit CVE requests.
- Research results reflect the source and evidence supplied; they are not a severity or exploitability score.
