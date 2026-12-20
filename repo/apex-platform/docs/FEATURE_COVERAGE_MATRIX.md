# Feature coverage matrix

This matrix covers the Module 39 research engine and its integration into APEX, current at 0.6.0; the research engine itself was introduced in 0.5.1. Status definitions:

- **Implemented**: code exists, is integrated, and has an automated test in this repository.
- **Partial**: a working subset exists, with the gap stated in the row.
- **Not implemented**: no code; listed so the gap is not mistaken for coverage.

A feature being implemented does not mean it is accurate on every real target. See `LIMITATIONS_AND_COVERAGE.md` and `RESEARCH_ENGINE.md`.

## A. Advanced static analysis

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Interprocedural data-flow analysis | Implemented | `research/semantic/engine.py` summaries, recursive simulation; `tests/test_research.py::test_interprocedural_flow` | Recursion depth and cross-file resolution are bounded |
| Taint analysis | Implemented | Context-aware `Taint` model; sanitizer tests | No dynamic dispatch or reflection |
| Source-to-sink tracking | Implemented | Ordered `FlowPoint` paths stored on candidates | Paths reflect static statements, not runtime traces |
| Trust-boundary identification | Implemented | Route decorators, Express handlers, WordPress hooks/handlers | Only recognised entry patterns |
| Authentication analysis | Partial | Auth decorators and calls collected (`_collect_auth`, `AUTH_RE`) | Not a full authentication-flow prover |
| Authorization analysis | Partial | WordPress capability and REST permission correlation; authz candidates | Generic frameworks beyond WordPress are not modelled |
| Security-sensitive function identification | Implemented | Sink tables in each adapter | Tables are curated, not exhaustive |
| Input validation analysis | Partial | Sanitizers and casts remove contexts; validation presence recorded | No data-validation semantics beyond known sanitizers |
| Output encoding analysis | Implemented | HTML context and escaping sanitizers (`html.escape`, `esc_html`, `escapeHtml`) | Template-engine auto-escaping is not modelled |
| Database query analysis | Implemented | SQL sinks; query-text-only inspection; parameterised queries excluded | ORM query builders are not modelled beyond raw methods |
| File handling analysis | Implemented | File sinks and `basename`/`secure_filename` sanitizers | Path canonicalisation and runtime checks are not modelled |
| Cryptographic usage analysis | Not implemented | — | Research engine does not add crypto-misuse rules; existing SAST rules are unchanged |
| Dependency behavior analysis | Not implemented | — | No dependency call-graph analysis in the research engine |
| Security invariant identification | Partial | Declared invariants in property testing | Invariants are operator-supplied, not inferred from code |
| Python support | Implemented | `py_adapter.py`, lab fixture, tests | Framework configuration not inferred |
| PHP support | Implemented | `php_adapter.py`, WordPress fixture | Token-based, no runtime include resolution |
| JavaScript/TypeScript support | Implemented | `js_adapter.py`, lab fixture | Inline arrow callbacks passed to `app.get` are not parsed |
| Java, Go, Rust, C, C++ support | Partial | `brace_adapter.py` heuristic profiles | Approximate extraction; no full AST or type analysis |
| Extensible language adapters | Implemented | `semantic/adapters.py::register_adapter` | — |
| Suspicious paths without signatures | Implemented | Taint engine produces flows independent of rule signatures | Only modelled sources/sinks |

## B. Coverage-guided fuzzing integration

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Dedicated orchestrator | Implemented | `research/fuzzing/orchestrator.py` | Single-process runs |
| AFL++ adapter | Implemented | `adapters.py`; reports unavailable when absent | Framework not bundled |
| libFuzzer adapter | Implemented | `adapters.py`; rejects source paths | Requires a built harness |
| Atheris adapter | Implemented | `adapters.py` | Python package not installed here |
| Jazzer adapter | Implemented | `adapters.py` | JVM tool not installed here |
| Jazzer.js adapter | Implemented | `adapters.py` | Node tool not installed here |
| Target discovery assistance | Implemented | `discovery.py::discover_targets`, `fuzz_plan` | Content-signature based |
| Fuzz harness management | Partial | `scaffold_harness` creates starter harnesses | No build system integration |
| Seed corpus management | Implemented | `seed_corpus`, `--corpus` | No corpus minimisation |
| Coverage tracking | Partial | Adapter stats are recorded when the fuzzer reports them | No unified coverage metric across frameworks |
| Test result persistence | Implemented | `fuzz_runs`, `fuzz_crashes`, `regression_tests` | — |
| Crash identification | Implemented | Adapter parsing and `CrashArtifact` | Depends on framework output format |
| Crash deduplication | Implemented | `crash.dedupe` | Signature normalisation is best-effort |
| Reproducibility | Implemented | Minimised input, command, environment and hash recorded | — |
| Regression test generation | Implemented | `crash.write_regression` | Generated tests are pytest-specific |
| Authorized local targets only | Implemented | `FuzzTarget` validation; CLI authorization attestation | — |
| Resource-limited isolation | Implemented | `run_isolated`: new session, rlimits, clean env, optional network namespace | `unshare` may be unavailable |
| No uncontrolled production fuzzing | Implemented | URL rejection and local-path checks | — |

## C. Property-based and differential testing

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Property-based testing | Implemented | `property.py::run_property` | Properties must be declared |
| Differential testing | Implemented | `differential` property kind | Compares declared observable outputs |
| Regression comparison | Partial | Falsifying examples retained; regression tests generated for fuzzing | No separate property regression database |
| Input validation consistency | Partial | Can be expressed as an invariant/differential property | No built-in validator oracle |
| Serialization consistency | Partial | Can be expressed as a differential property | No built-in serializers |
| Application state invariants | Implemented | `invariant` property kind | Operator supplies the check |
| Permission enforcement consistency | Partial | Expressible as a differential property | No built-in identity model |
| API behavior consistency | Partial | Expressible as a differential property | No HTTP harness generator |
| Researcher-defined properties | Implemented | JSON spec, `apex property-test` | — |

## D. WordPress vulnerability research

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Authorized core/plugin/theme analysis | Implemented | `research/wp_research.py`, PHP fixture | Source only |
| Missing authorization checks | Implemented | `WP-PHP-CAP`, REST permission correlation | Static evidence only |
| Improper capability verification | Implemented | Capability inventory and hypotheses | Does not prove every path |
| Unsafe input-to-output flows | Implemented | Taint and WordPress HTML candidates | — |
| Incorrect output escaping | Implemented | Escaping sanitizers and HTML context | Template escaping not modelled |
| SQL construction weaknesses | Implemented | `$wpdb` without `prepare()` candidate | Query builders not modelled |
| Insecure AJAX handlers | Implemented | AJAX hook/handler correlation, public flags | Runtime registration not observed |
| REST API permission weaknesses | Implemented | Permission callback correlation | Dynamic routes not observed |
| Insecure file handling | Implemented | Upload/file rules mapped to hypotheses | — |
| Unsafe deserialization | Implemented | Deserialization rule mapped | — |
| Insecure hooks and callbacks | Partial | Hook inventory and handler correlation | Cross-file callback resolution is partial |
| Authentication/session weaknesses | Partial | Auth checks collected | No session-flow analysis |
| Multisite isolation weaknesses | Implemented | `switch_to_blog` check | Single static window |
| Insecure custom application logic | Partial | Generic taint plus WordPress checks | No application-specific oracle |
| Correlate functions, hooks, capabilities, handlers | Implemented | Per-handler entry map and inventory | Unresolved handlers are recorded, not guessed |
| No confirmation from suspicious patterns | Implemented | `STATIC` policy, candidate-only state | — |

## E. Novel vulnerability hypothesis generation

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Identify dangerous paths without a signature | Implemented | Taint engine | Modelled sources/sinks only |
| Analyze application architecture | Partial | Entry points, trust boundaries and components | No full architecture reconstruction |
| Identify trust boundaries | Implemented | Entry correlation | Recognised patterns only |
| Identify security-sensitive code | Implemented | Sink catalogue | Curated |
| Detect unusual execution paths | Partial | Taint paths and interprocedural calls | No anomaly baseline |
| Compare application behavior | Partial | Differential testing | Requires two local targets |
| Explain why behavior may violate a property | Implemented | Hypothesis fields: unsafe operation, missing validation, impact | Template explanations, not AI reasoning |
| Identify missing evidence | Implemented | `missing_verification` on every hypothesis | — |
| Recommend safe validation | Implemented | Missing-verification text recommends isolated reproduction | — |
| AI-generated hypotheses unconfirmed | Implemented | No AI confirmation path; `verify()` guards | No AI integration exists |
| AI assistance | Not implemented | — | No model integration; hypotheses are rule/engine-derived |

## F. Crash and anomaly analysis

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Preserve test input | Implemented | Crash artifact with SHA-256 | — |
| Preserve execution metadata | Implemented | Command, exit code, duration, environment | Framework-dependent |
| Capture stack traces | Partial | Parsed from fuzzer output when present | Not guaranteed |
| Identify affected components | Partial | Target and adapter recorded | No symbolisation |
| Group duplicate failures | Implemented | `dedupe` | Best-effort signatures |
| Minimise reproducible cases | Implemented | `minimize_bytes`, bounded to 5 | Byte-level only |
| Determine security relevance | Implemented | `triage` candidate/unlikely/unknown | Heuristic |
| Generate regression test | Implemented | `write_regression` | pytest only |
| Store evidence securely | Partial | Database and local artifact files | No encryption at rest |
| Distinguish crash/bug/reliability/security | Implemented | Crash kinds and security relevance | A crash is never auto-promoted |

## G. Novel vulnerability classification

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Map to CWE | Implemented | Rule and hypothesis CWE maps | Curated mappings |
| Map to OWASP | Implemented | Hypothesis OWASP field | Curated mappings |
| Relevant security standards | Partial | OWASP/CWE only | No broader standards mapping |
| Existing CVE records | Implemented | Advisory correlation, `cve_matches` | Requires supplied advisories |
| Known vendor advisories | Implemented | Local advisory provider | Requires advisory file |
| Check whether already known | Implemented | `classify()` novelty | Unassessed without advisories |
| Outcome taxonomy | Implemented | `Outcome` enum with six outcomes | — |
| No invented CVE identifiers | Implemented | No generation path; regex gate on assignment | — |

## H. Responsible disclosure workflow

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Private report generator | Implemented | `build_disclosure` | No PDF/DOCX disclosure export; assessment reports have optional PDF |
| Affected product/component/version | Partial | Component and file in hypothesis; version passed for correlation | Not every report field is auto-filled |
| Description and root cause | Partial | Title, detail, data flow | Root cause is static inference |
| Security impact | Implemented | `potential_impact` | Not a severity proof |
| Preconditions | Partial | Trust boundary and reachability | — |
| Evidence | Implemented | Evidence records and reproduction record | — |
| Safe reproduction information | Implemented | Reproduction method, observed, hash | Must be completed by operator |
| Remediation suggestions | Implemented | Remediation field | Generic guidance |
| Testing limitations | Implemented | Limitations per rule and hypothesis | — |
| Relevant CWE | Implemented | CWE field | — |
| CVE duplication assessment | Implemented | Novelty/advisory correlation | Requires advisories |
| Private export | Partial | Record dictionary available programmatically | No CLI/API export command |
| No automatic publication | Implemented | Approval gates; nothing sends | — |

## I. CVE coordination

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Candidate report preparation | Implemented | Disclosure record | — |
| Product identification | Partial | Component name | No vendor product database |
| Affected version identification | Partial | Version parameter for matching | Not inferred from source |
| Duplicate checking | Implemented | Advisory correlation | Requires advisory data |
| Disclosure status tracking | Implemented | State machine with timeline | — |
| Vendor communication tracking | Partial | States and timeline entries | APEX does not send messages |
| CNA identification | Implemented | `cna` field on CVE record | Operator supplies it |
| CVE request documentation | Implemented | `request_cve` | No submission |
| Assigned identifier recording | Implemented | `assign_cve` with authority and evidence | — |
| Final advisory correlation | Partial | CVE records list | No published-advisory ingestion after assignment |
| Identifier only after assignment | Implemented | Regex, state and attribution gates; tests | — |

## J. Research quality metrics

| Capability | Status | Evidence | Gap |
|---|---|---|---|
| Novel vulnerability candidates | Implemented | `research_metrics` by outcome | Novelty depends on advisories |
| Reproducible findings | Implemented | Outcome and reproduction counts | — |
| Validated vulnerabilities | Implemented | Research validation states | Never CONFIRMED automatically |
| Duplicate findings | Partial | Deduplication of candidates | Advisory duplicates only with data |
| Ordinary software bugs | Implemented | Outcome taxonomy | — |
| Fuzzing coverage | Partial | Adapter stats when reported | No unified coverage |
| Fuzzing execution statistics | Implemented | `fuzz_runs` | — |
| Regression tests | Implemented | `regression_tests` | — |
| False-positive rate | Partial | Quality harness covers existing rules; research fixtures are paired | No real-world rate |
| Time to reproduce | Partial | Reproduction timestamp; duration recorded for scans | No dedicated metric |
| Report completeness | Implemented | `report_completeness` | — |
| Never advertise candidates as confirmed | Implemented | Metrics schema and UI labels | — |

## K. Integration requirements

| Integration | Status | Evidence |
|---|---|---|
| Existing WordPress analysis | Implemented | `wp_research` uses `wordpress.phpscan` |
| Existing PHP static analysis | Implemented | PHP adapter and WordPress scanner reuse |
| JavaScript analysis | Implemented | JS adapter |
| Python analysis | Implemented | Python adapter |
| API security assessment | Partial | Existing API modules unchanged; research findings use shared store |
| CVE intelligence | Implemented | Advisory correlation and CVE records |
| Evidence verification | Implemented | `verify()` research guards |
| Reporting | Implemented | Existing report renderers |
| Central orchestration | Implemented | Scanner `research` module/profile |
| Unified findings database | Implemented | `research_candidates` plus findings table |
| Every result enters verification | Implemented | `report_research` calls `ctx.report` |
| Incremental controlled validation | Implemented | Paired vulnerable/clean fixtures and tests |
| No fake discoveries in demos | Implemented | Fixtures are real local code; no canned results |

## Broader v4.0 directive

The 0.4.0 platform already implemented large parts of the wider v4.0 directive (reconnaissance, web and API assessment, WordPress, intelligence, verification, reporting). This delivery adds Module 39 and the integration points above. It does not claim to complete every remaining v4.0 item. Known gaps that remain outside this delivery:

| Area | Status | Note |
|---|---|---|
| Isolated browser testing (Playwright or equivalent) | Not implemented | No browser automation dependency or module |
| AI-assisted code explanation | Not implemented | No model integration |
| Shared relationship graph expansion for research | Partial | Research findings use the existing asset and finding store; no new research-specific graph edges |
| Cryptographic misuse research rules | Not implemented | Not added in this delivery |
| Dependency behavior analysis | Not implemented | Not added in this delivery |
| Disclosure report PDF/DOCX export | Not implemented | Records are structured data only |
| API endpoints for starting research or fuzzing | Not implemented by design | Execution is local CLI only |
| CVE submission to a CNA | Not implemented by design | APEX records, it does not submit |

Anything not listed as implemented above should be treated as absent, no matter how complete the user interface looks.
