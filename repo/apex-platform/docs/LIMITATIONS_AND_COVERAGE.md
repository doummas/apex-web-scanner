# Limitations and coverage

## Registry coverage
- 143 tests are registered (registry version 2026.12.2; APEX 0.6.1) and all 143 are marked implemented. "Implemented" means code exists and was exercised by at least one test in this repository; it does not mean the check is complete or accurate on real systems.
- 106 of the 143 have both a positive and a negative lab or fixture case in the `apex quality` harness. The 9 research rules instead have paired vulnerable/clean fixtures in `apex/lab/fixtures/research` and dedicated tests in `tests/test_research_lab.py`; they are not part of the quality harness counts. The remainder have only partial unit tests or none: the DNS, TLS and port tests, WEB-CSP-001, WEB-HTTPS-001, WEB-SSRF-001 (parameter-name heuristic, fires on any url= parameter), API-JWT-001 (CLI only, not part of a scan module), WP-DET-001, WP-THM-001, WP-REST-001, WP-WOO-001, WP-MS-001, WP-PHP-EXEC, SRC-SEC-001, SCA-DEP-001, the database and service live probes, API-BOLA/BFLA/DATA/GRPC, NET-UDP-001, NET-SEG-001, WP-INTEG-001, the nine research rules, and the two Nuclei tests (these are tested by dedicated tests, but not part of the quality harness).
- Per-scan coverage is computed from the tests applicable to that scan. Tests that need input APEX cannot invent (test identities, artifact files, a Nuclei binary) are recorded as skipped or blocked with the reason, never as executed.

## How the 73 added tests were checked
- 46 artifact reviewers (OS, identity, database/firewall config, container, cloud, privacy, IoT/ICS, WordPress, mobile, desktop, AI, blockchain): run against synthetic bad and good fixtures in `apex/lab/fixtures/artifacts` (regenerate with `python3 scripts/gen_artifact_fixtures.py`). They read exported files only. They do not query Active Directory, Entra ID, cloud APIs, devices or stores. The end-of-life table is a small snapshot. Package patch status needs an advisory file; without one the reviewer says so instead of reporting clean.
- 17 active web checks and 8 API/protocol checks: run against the local lab (vulnerable and clean variants). BOLA, BFLA and API-DATA need identities supplied by the operator. SSTI, NoSQL, LDAP, XPath, traversal and prototype checks report POTENTIAL; they show a differential, not exploitation.
- 5 live service probes: run against fake Redis, MongoDB, Elasticsearch, UDP and gRPC servers that emulate only the handshake bytes. They were not run against the real products.
- 2 Nuclei tests: run against the real Nuclei 3.11.1 binary and a clone of the public default template repository, targeting the lab only. Not run against any real-world target.

## Specific limits
- The 0.6.1 detection-quality audit inventoried the declared verification policy of all 143 rules but manually reviewed the evidence semantics of the high-risk families listed in DETECTION_QUALITY.md. It is not a semantic audit of every detector.
- Detection-quality status and confidence are rule-based ordinal assessments, not calibrated probabilities. No empirical calibration exists.
- DOM XSS, reflected XSS, stored XSS and postMessage have no JavaScript-rendering browser execution and stay POTENTIAL.
- Command injection (WEB-CMDI-001), request smuggling (WEB-SMUG-001) and stored XSS (WEB-SXSS-001) are LAB_ONLY. The lab emulates command evaluation of an arithmetic echo; no process is spawned.
- SSRF candidates are chosen by parameter name or sample value; APEX sends nothing to internal addresses.
- XXE tests an internal entity only. Traversal is a normalisation differential (`x/../name` against `name`) and never requests system files.
- gRPC reflection needs the optional grpcio package and a reachable host:port supplied by the operator.
- Redis is probed with PING only. MongoDB is probed with hello and a nameOnly listDatabases whose names are discarded. UDP probing sends one DNS status query and one NTP client request; silence is reported only as open or filtered.
- Segmentation results describe one vantage point.
- Nuclei: needs the external binary and a template directory (neither is bundled); template quality is the template author's; APEX cannot see each request Nuclei makes, so scope is enforced by pre-checking the target, passing rate and concurrency limits, and discarding out-of-scope results.

## Not built or not tested
- React/TypeScript/Tailwind dashboard: not built. A vanilla JavaScript dashboard is provided.
- Docker image and compose file: written, never built or run (no Docker in the build environment). The Nuclei lines in the Dockerfile are untested.
- WordPress diagnostic agent plugin (PHP, including the 0.4.0 additions for roles and application passwords): written, never executed (no PHP available).
- NVD, OSV, CISA KEV, EPSS and WPScan clients: tested only against mocked HTTP transports.
- PostgreSQL: not tested. SQLite is the tested backend.
- pcapng captures are not supported by the wireless reviewers.
- No users/RBAC: only an optional shared bearer token for the API. Scans run in the API process, with no job queue. Test identities and file-path options are deliberately not settable through the API; identities are not persisted with the scan options.
- Analyst review dispositions are append-only and instance-scoped. They do not change verification state or suppress findings globally. A dashboard review workflow is not implemented; reviews are available through the API and persistence layer.
- Reports cover the structured assessment-report specification implemented in `apex/reporting`; every field is derived from persisted records and missing fields are shown as "Not recorded". Timeline events are derived from existing execution records rather than a separate immutable event stream. CVE/CVSS enrichment does not perform live provider lookups at export time. DOCX export is optional and requires `python-docx`; absence of the dependency is reported rather than replaced with fabricated output.
- Version matching ignores distribution back-ports.
- Static analysis is function-scoped, heuristic, and gives both false positives and false negatives.
- Free WPScan API use is non-commercial; service integration needs a paid plan. WPScan responses are kept in memory only.

## Measurement caveats
- The lab apps are Python imitations, not real WordPress or Apache.
- `apex quality` reports TP=116, FP=0, FN=0 on the lab ground truth (precision 1.0, recall 1.0), but the rules and fixtures were written together. This is a regression check, not real-world precision or recall.
- Real-target false-positive and false-negative rates are unknown.
- The 0.6.1 lab harness remains TP=116, FP=0, FN=0 at rule-presence granularity. No independent holdout corpus, mutation-based false-negative measurement or instance-level accuracy estimate was built.
