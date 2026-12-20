# Known limitations

Version 0.11.0. This file lists limitations that materially affect what the research engine can do. It is not exhaustive; see `LIMITATIONS_AND_COVERAGE.md` for the wider platform and `RESEARCH_ENGINE.md` for design detail.

## Evidence and status

- A research candidate is a hypothesis. It is not a confirmed vulnerability, regardless of how plausible the data flow looks.
- Static analysis alone can never confirm a finding. `verify()` prevents research findings from reaching `CONFIRMED`.
- `RESEARCH_VALIDATED` requires an explicit policy, review and independent evidence. It is still not `CONFIRMED`.
- Novelty is `unassessed` unless an advisory file is supplied. "No matching advisory found" does not prove novelty.
- A crash is never automatically a security vulnerability. Crash triage reports a bucket and a security-relevance judgement, not a confirmed defect.
- A falsified property or a differential result is a behavioural signal, not proof of security impact.

## Static analysis

- Python, PHP and JavaScript/TypeScript have dedicated parsers; Java, Go, Rust, C and C++ use heuristic brace profiles with approximate extraction.
- The JavaScript adapter does not parse inline arrow callbacks passed directly to `app.get(...)`. Named handlers are supported.
- Dynamic dispatch, reflection, runtime includes, template auto-escaping and framework configuration are not modelled.
- The PHP adapter is token-based and does not execute or resolve includes at runtime.
- Cross-file callback resolution is partial; unresolved handlers are recorded instead of guessed.
- Sanitizer tables are curated. Unknown sanitizers are not recognised, and a known sanitizer may be applied incorrectly by the target code.
- There is no cryptographic-misuse research rule and no dependency call-graph analysis in this subsystem.
- Security invariants are operator-supplied, not inferred.
- Static analysis can produce false positives and false negatives. No real-world precision or recall is claimed.

## Dynamic testing

- No fuzzer is bundled. AFL++, libFuzzer, Atheris, Jazzer and Jazzer.js must be installed; absent frameworks are reported as unavailable.
- No fuzz campaign was run for the benchmark, so no coverage or throughput numbers are claimed.
- Isolation uses resource limits, a new session, a clean environment and an optional network namespace. It is not a security sandbox and does not use seccomp or cgroups.
- Crash stack extraction and classification depend on framework output formats.
- Minimisation is byte-level and bounded to five cases.
- Property and differential tests only run properties supplied by the operator. No built-in security oracle exists.
- Differential tests require two runnable local targets and compare only declared observable outputs.

## WordPress

- Source is required; there is no runtime hook or route discovery.
- Static evidence cannot confirm missing authorization. A nonce is never treated as authorization, but a detected capability check is not proof that it runs on every path.
- Multisite and WooCommerce checks use bounded static windows and can miss indirect control flow.
- The WordPress diagnostic agent and a real WordPress installation were not available in the build environment; research was validated on PHP fixtures, not a live WordPress site.

## Disclosure and CVE

- APEX drafts and records; it does not contact vendors, publish reports or submit CVE requests.
- Disclosure export is structured data only. The assessment report engine can export PDF and DOCX when their optional dependencies are installed, but there is no dedicated PDF/DOCX disclosure-report generator.
- CVE identifiers are recorded only after an authorized assignment with evidence. APEX never generates identifiers.
- Product and version identification are partly operator-supplied; there is no vendor product database.
- Disclosure records may contain contact details and reproduction evidence in plaintext in the database.

## Interfaces and operations

- Research execution is CLI-only. The API is read-only and has no endpoint to start scans, fuzzing or disclosure actions.
- API authentication remains an optional shared bearer token with no role-based access control.
- SQLite is the tested backend. The PostgreSQL upsert branch is untested.
- The dashboard is vanilla JavaScript, not React/TypeScript/Tailwind, and has no research execution controls.
- Browser-based dynamic testing is optional: the Playwright adapter exists but reports unavailable unless a real engine imports and launches. It was unavailable in this build environment.
- AI-assisted explanation or hypothesis generation is not implemented.
- No independent security audit or penetration test has been performed.

## Application intelligence (0.8.0, extended in 0.10.0)

- No browser runtime is bundled. The optional Playwright adapter was not validated here, so browser-executed DOM state, client-side routing and JavaScript-enforced controls were not observed. Browser subresources are scope-checked by a route interceptor but do not pass through `ScopedClient`.
- Business-logic and application-state exploration is not implemented. APEX does not submit business-critical forms or alter production records.
- Source-code to runtime correlation is not implemented. No verified source-to-runtime data-flow path is claimed.
- After a crawl, dispatch is inventory-aware: tests whose required asset type was not observed are skipped with a recorded reason. Discovery rules and operator-supplied targets are exempt. The scan is not fully adaptive; no machine-learned prioritisation or autonomous test synthesis is implemented.
- Authorization observations exist only when authorized identities are supplied to the existing API checks. Without them the authorization matrix is unassessed.
- The existing WordPress engine is retained; no runtime WordPress hook discovery or new WordPress scanner was added.
- Application diagrams are generated from recorded nodes and edges. Inferred edges were not executed, and a diagram is not proof of an exploitable path.
- Research hypotheses are not findings. They never enter confirmed-vulnerability counts and are not automatically exploited.
- PNG export is not implemented, and no rasteriser dependency is bundled.
- Robots-blocked and discovered-but-unvisited URLs remain distinct from observed pages. Their absence from assessment is recorded as a coverage gap, not as evidence of security.
- Laboratory fixtures were written with the implementation. Results demonstrate pipeline behaviour, not real-world precision or recall.

## Deep scanning and application discovery (0.10.0)

- Scan profiles change bounded coverage, not scan duration. A longer duration is
  not evidence of deeper assessment.
- Sitemap page references are capped at `max_pages * 4`. Beyond that cap,
  references are counted as omitted; their pages are not requested and their
  controls are not assessed. The application map records this as an open
  assumption.
- Sitemap discovery follows same-origin references only. Cross-origin sitemap
  documents are skipped.
- URL canonicalisation is used for deduplication identity. It deliberately does
  not resolve dot segments, because doing so could change server-side
  authorization semantics.
- Duplicate content is detected with a bounded response fingerprint. It is a
  content-identity observation, not semantic clustering.
- `quick`, `standard`, `deep` and `comprehensive` select different existing
  module sets and crawl budgets. `deep` and `comprehensive` are not separate
  scanners.
- Optional browser traffic acquires from the same shared per-target ResourceBudget as the HTTP client. The budget does not grant authorization: scope is checked first. Browser use remains unvalidated in this environment because the Playwright Python runtime is absent.
  Browser subresources are scope-checked by the route interceptor but do not
  pass through `ScopedClient`.
- The deep laboratory has 260 generated pages plus fixtures and is synthetic. It
  demonstrates crawler behaviour, not real-world coverage or accuracy.
- Benchmark times include the configured scope rate limit and are not capacity
  claims. The `comprehensive` profile observed no more pages than `deep` because
  the synthetic fixture has no additional reachable content.
- No machine-learned crawl prioritisation, business-state exploration or
  source-to-runtime correlation is implemented.

## Measurement

- Laboratory fixtures are tiny, hand-written and authored alongside the rules. They demonstrate pipeline behaviour, not real-world accuracy.
- Benchmark timings are dominated by process startup on tiny files and are not capacity measurements.
- `apex quality` is a regression harness with hand-labelled lab ground truth, not an independent evaluation.
- The research rules are not included in the `apex quality` counts; they have separate paired fixtures and tests.

## Source code intelligence (0.9.0)

- Python is parsed with the standard AST. PHP and JavaScript/TypeScript use the
  existing approximate adapters; other languages are inventoried only.
- Dynamic dispatch, reflection, generated code, runtime includes and framework
  configuration are not modelled.
- Call-graph resolution is limited to unique local symbols. Unresolved calls are
  recorded rather than guessed.
- Dependency entries are inventory, not a vulnerability assertion.
- No live file watcher or IDE integration is implemented. Incremental analysis is
  operator-triggered.
- No source-to-runtime correlation is implemented or claimed.
- Static source findings never confirm a vulnerability.
- The source navigator reads at most 2 MB from a file recorded in a stored
  snapshot under the registered root.

## Module 25 edge-case research (0.9.0)

- Only five active probes are implemented: single-use state, concurrency,
  cache-key consistency, parser precedence and fail-open authorization.
- Areas 25.3, 25.5, 25.7-25.10 and 25.12-25.20 are not implemented. APEX does not
  claim complete unknown-vulnerability coverage.
- Probes require `LAB_ONLY` mode and a loopback target. Results apply to synthetic
  laboratory state only.
- The cache observation is an anomaly, not a vulnerability. No cross-tenant
  private data is requested.
- Laboratory success is a regression result, not real-world precision or recall.


## 0.12.0 scan-as-code limits

- No declarative rule language or `apex rule lint/test`; no language/framework rule selectors.
- The planner maps rules to modules statically and reports request ceilings, not predictions.
- Time windows are enforced at launch only; pause stops network requests but not analysis already running.
- Inheritance refuses URL patterns and path prefixes it cannot prove narrower than the parent, so some valid narrowings must be written more explicitly.
- Source paths, artifact mappings and test identities cannot be set from the API or dashboard.
- Dashboard live controls are covered by API tests, not by a browser test against a live scan.
