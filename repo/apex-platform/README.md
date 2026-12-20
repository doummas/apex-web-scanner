# APEX - authorized security assessment platform

APEX is a scope-enforced security assessment and vulnerability research platform written in Python. It performs non-destructive web, API, WordPress, DNS/TLS/port and source/IaC checks, adds an integrated research engine for authorized local source and isolated dynamic testing, records evidence for every finding, and reports honestly what was and was not tested.

Read first: [docs/LIMITATIONS_AND_COVERAGE.md](docs/LIMITATIONS_AND_COVERAGE.md), [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) and [docs/DEV_COMPLETION_REPORT.md](docs/DEV_COMPLETION_REPORT.md). For the research engine, start with [docs/RESEARCH_ENGINE.md](docs/RESEARCH_ENGINE.md) and [docs/FEATURE_COVERAGE_MATRIX.md](docs/FEATURE_COVERAGE_MATRIX.md). Reporting details, templates, formats, sections, profiles and provenance rules are in [docs/REPORTING_ENGINE.md](docs/REPORTING_ENGINE.md). The read-only module catalogue and its honest limits are in [docs/MODULE_CONTROL.md](docs/MODULE_CONTROL.md). Application inventory, provenance rules and integrated diagrams are in [docs/APPLICATION_INTELLIGENCE.md](docs/APPLICATION_INTELLIGENCE.md). Deep crawl profiles, sitemap recursion, browser adapter honesty, measured coverage and explicit limits are in [docs/DEEP_SCANNING.md](docs/DEEP_SCANNING.md). Native source analysis and its validated limits are in [docs/SOURCE_CODE_INTELLIGENCE.md](docs/SOURCE_CODE_INTELLIGENCE.md). The implemented Module 25 laboratory probes and their honest coverage boundary are in [docs/EDGE_CASE_RESEARCH.md](docs/EDGE_CASE_RESEARCH.md). The 0.6.1 detection-quality gate, corrected rule behaviour, measurements and remaining gaps are documented in [docs/DETECTION_QUALITY.md](docs/DETECTION_QUALITY.md). The specification describes a very large platform; this repository implements a real, tested subset of it and says precisely which parts are catalogue entries only.

## Safety model

- Use only on systems you own or are explicitly authorized to test.
- Every scan needs an allowlist (domains and/or CIDRs), optional exclusions and ports, a rate limit, a concurrency limit, a per-target request budget and a confirmed authorization attestation. Requests outside scope are refused before they are sent, including redirect hops.
- Five modes: PASSIVE, READ_ONLY, SAFE_ACTIVE, AUTHENTICATED_AUDIT, LAB_ONLY. A test that needs a higher mode than the scan has is recorded as blocked.
- Emergency stop (API, CLI, dashboard button) refuses all further scoped requests and cancels running scans.
- No exploitation, no denial of service, no credential attacks, no evasion, no user enumeration, no download of sensitive files (existence checks use HEAD and a one-byte range request).
- The research engine analyses authorized local source only. It never contacts a remote target, never exploits a finding, never publishes a disclosure and never invents or assigns a CVE identifier. A research candidate is never automatically a confirmed vulnerability.
- Every scan start, finish, cancel and emergency stop is written to an audit log table.
- Reports consume persisted observations only. Missing fields are shown as "Not recorded", findings are never promoted by the report layer, and a finding absent from a later scan is not automatically marked resolved.

## Install

Requires Python 3.11 or newer (developed on 3.14).

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env     # optional
```

## Quick start (local lab, safe)

```bash
# terminal 1: intentionally vulnerable WordPress-like lab (127.0.0.1 only)
apex lab serve --kind wp-vuln --port 9002
# terminal 2
apex wp-scan http://127.0.0.1:9002 --allow-cidr 127.0.0.0/8 --authorized-by "me" --reference "local lab" \
  --i-am-authorized --mode LAB_ONLY --offline \
  --advisory-file apex/lab/fixtures/advisories.json --out ./out --fmt md --fmt sarif
```

Other commands:

```bash
apex scan https://example.org --allow-domain example.org --authorized-by "Name" --reference "ticket-123" --i-am-authorized
apex scan https://example.org --profile deep --allow-domain example.org --authorized-by "Name" --reference "ticket-123" --i-am-authorized --options-file opts.json
apex sast ./some/source/tree          # Python AST, PHP/WordPress, secrets, IaC (never touches the network)
apex phpscan ./wp-content/plugins/x   # WordPress PHP static analysis
apex iac ./infra                      # Dockerfile, Kubernetes, Terraform, GitHub Actions, IAM JSON
apex sca ./project                    # dependency list + OSV lookup (network)
apex registry --implemented-only      # test registry
apex scan http://127.0.0.1:9001 --profile active --options-file opts.json ...   # active web, API and service checks
apex review --test OS-LNX-001 ./exports/sshd_config   # offline artifact review (apex review-list shows the ids)
apex nuclei run <target> --custom ./templates ...      # optional Nuclei integration, see docs/NUCLEI.md
apex research ./some/source/tree      # semantic source-to-sink research (local only)
apex research apex/lab/fixtures/research/vuln --json   # paired lab fixture demo
apex fuzz ./harness --i-am-authorized --seconds 30     # requires an installed fuzzer
apex property-test props.json         # declared property/differential tests
apex disclosure metrics               # research and disclosure counts
apex source projects                  # persisted source-intelligence projects
apex source history <project-key>     # snapshot history and incremental counts
apex source diff <old> <new>          # compare recorded source findings
apex quality                          # lab ground-truth evaluation
apex serve                            # API + dashboard on http://127.0.0.1:8000
apex report <scan_id> --fmt sarif
apex report <scan_id> --fmt html --template executive --out report.html
apex report <scan_id> --fmt pdf --template technical --out report.pdf    # needs .[pdf]
apex report <scan_id> --fmt docx --template source_audit --out report.docx  # needs .[docx]
apex report-templates
apex intel version-match plugin apex-demo-gallery 1.2.0 apex/lab/fixtures/advisories.json
```

## Scan as code (0.12.0)

```bash
apex init --path apex.yaml --policy standard --target https://app.example.org/ --allow-domain app.example.org
apex config validate apex.yaml && apex scan --config apex.yaml --plan   # dry run, no network traffic
```

See `docs/SCAN_AS_CODE.md`. The dashboard has a scan builder at `#/builder` and per-module settings at `#/modules`.

## Tests

```bash
python -m pytest tests -q
```

The suite exercises scope, client limits, verification rules, registry and coverage, deep discovery budgets and crawl behaviour, orchestration (isolation, cancel, resume), the web and WordPress checks against the local lab with positive and negative cases, static analysers, the research engine (semantic flows, paired vulnerable/clean fixtures, fuzzing safety, crash triage, property testing, disclosure and CVE gates), persistence, reports (SARIF structure, HTML escaping, templates, provenance, quality checks, timeline, comparison lifecycle and PDF export), the API and the CLI. See the benchmark report for the last recorded results.

## Layout

| Path | Purpose |
|---|---|
| `apex/core` | scope, scoped HTTP client, findings and verification, registry, graph, orchestrator, risk |
| `apex/recon` | fingerprinting, DNS, TLS, ports, live read-only service probes |
| `apex/web` | crawler, web checks, active web checks, JavaScript analysis, API discovery, API authorization and protocol checks |
| `apex/artifacts` | offline reviewers for exported configs, manifests and source (46 reviewers) |
| `apex/nuclei_adapter.py` | optional Nuclei integration (default and custom templates) |
| `apex/wordpress` | detection, version evidence, plugin/theme inventory, PHP static analysis, read-only agent client, engine |
| `apex/research` | semantic taint engine, WordPress research, fuzzing orchestration, property/differential testing, disclosure and CVE records, persistence |
| `apex/intel` | version matching and providers (local file, WPScan, NVD, OSV, CISA KEV, EPSS) |
| `apex/sast`, `apex/domains` | Python AST, secrets, IaC, CI, IAM, SCA |
| `apex/source_intel` | native source inventory, AST facts, call/data-flow graphs, incremental snapshots and genealogy |
| `apex/edgecases` | Module 25 active laboratory probes and the isolated synthetic edge lab |
| `apex/reporting` | JSON, Markdown, HTML, SARIF 2.1.0, CSV, optional PDF/DOCX; 21 templates, sections, branding, profiles, provenance, quality checks, timeline and scan comparison |
| `apex/api` | FastAPI app and vanilla-JS dashboard |
| `apex/lab` | local vulnerable and clean apps, research fixtures, synthetic advisories |
| `apex/quality.py` | lab ground truth and metrics |
| `wp-agent/` | optional read-only WordPress diagnostic plugin (PHP, not executed during development) |
| `docs/` | architecture, methodology, rules, limitations, research engine, coverage matrix, benchmark, security audit, release notes, development report |
| `examples/` | reports produced by real scans of the local lab |

## Vulnerability intelligence and licensing

The local advisory file works offline. NVD, OSV, CISA KEV and EPSS clients exist and are tested against mocked responses only; they were not exercised against the live services. The WPScan client keeps data in memory only because [WPScan's API terms](https://wpscan.com/api/) do not permit caching or permanent storage of its vulnerability data and require an Enterprise account for service integrations. The free tier is for non-commercial use; check the terms before using it. The advisories shipped in `apex/lab/fixtures/advisories.json` are synthetic.

## Fixtures and optional tools

Artifact-reviewer fixtures are synthetic and regenerated with `python3 scripts/gen_artifact_fixtures.py`. Nuclei and its templates are installed separately (`scripts/install_nuclei.sh`); gRPC reflection needs `pip install -e ".[grpc]"`.
