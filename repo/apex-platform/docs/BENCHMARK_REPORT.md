# Benchmark report

Measurements below are labelled by the version that recorded them. Unless a section says otherwise, they were taken on the local development machine described below, against hand-written laboratory fixtures in this repository. They are regression and pipeline measurements, not real-world precision, recall or performance claims.

## Reporting benchmark (0.11.0)

Measured 2026-12-20 with `python scripts/benchmark_reporting.py --scan-id 7d1832d4f05c --runs 3` on the development sandbox: Python 3.14.8, Linux, SQLite. The scan is a persisted synthetic WordPress laboratory assessment with 18 findings. The script builds the report model once, then times three export repetitions per format and reports the median. It performs no network access and changes no stored record.

| Format | Median | Minimum | Maximum | Output bytes |
|---|---:|---:|---:|---:|
| JSON | 0.0063 s | 0.0060 s | 0.0097 s | 654,842 |
| Markdown | 0.0034 s | 0.0034 s | 0.0037 s | 137,485 |
| HTML | 0.0050 s | 0.0050 s | 0.0075 s | 234,673 |
| SARIF | 0.0002 s | 0.0002 s | 0.0013 s | 29,340 |
| PDF | 0.1450 s | 0.1414 s | 0.2357 s | 103,439 |
| CSV | 0.0030 s | 0.0029 s | 0.0032 s | 5,573 |
| DOCX | 0.3718 s | 0.3679 s | 0.3958 s | 46,437 |

Interpretation and caveats:

- This is a reporting-engine regression measurement on one persisted synthetic scan. It is not scanner throughput, capacity planning or a real-world performance claim.
- PDF and DOCX use optional dependencies. The script reports either format as unavailable when its dependency is absent instead of timing fabricated output.
- Output size varies with the selected template, sections, filters, branding and evidence visibility. These values apply only to the recorded invocation above.
- The scan was produced by a laboratory assessment. Its 18 findings are not evidence of real-world detection performance.

## Deep discovery benchmark (0.10.0)

Measured 2026-12-19 with `python scripts/benchmark_deep_scan.py --json` on the development sandbox: Python 3.14.8, Linux, SQLite, synthetic deep laboratory on 127.0.0.1, `LAB_ONLY` scope, 50 requests/second rate limit, concurrency 8. Each profile ran three times; wall-clock and CPU values are medians. No external network access was used and no artificial delays were added beyond the scope rate limit.

| Profile | Pages observed | Endpoints | Requests | Median time | Median CPU | Peak RSS | Limit reason | Sitemap refs omitted |
|---|---:|---:|---:|---:|---:|---:|---|---:|
| `quick` | 20 | 21 | 27 | 0.565 s | 0.096 s | 55.3 MB | `max_pages` | 185 |
| `standard` | 150 | 151 | 157 | 3.349 s | 0.511 s | 57.3 MB | `max_pages` | 0 |
| `deep` | 270 | 271 | 277 | 5.956 s | 0.895 s | 59.0 MB | none | 0 |
| `comprehensive` | 270 | 271 | 277 | 5.966 s | 0.890 s | 59.1 MB | none | 0 |

Interpretation and caveats:

- Coverage and limits are reported alongside time because duration alone says nothing about assessment depth.
- `comprehensive` observed the same 270 pages as `deep` because the synthetic fixture contains no additional reachable content. This is not evidence that the profiles are equivalent on real applications.
- `quick` records 185 sitemap references beyond its 80-reference cap as omitted. They were not requested and are not counted as assessed pages.
- The fixtures were authored with the implementation. These are regression measurements, not real-world precision, recall or capacity claims.
- Browser availability was `false` because Playwright is not installed. No browser state or endpoint observations are claimed.
- Full suite at this revision: see the release notes for the recorded result. A skipped optional capability is not a pass.

## Environment

- Python 3.14.8
- Linux sandbox, SQLite backend
- No GPU, no external network access during these runs
- Fuzz frameworks present: libFuzzer detection only; AFL++, Atheris, Jazzer and Jazzer.js were not installed

## Method

```
python scripts/benchmark_research.py
python -m pytest -q
python -m apex.cli quality
```

The benchmark script runs each fixture three times and reports the median wall-clock time. Fixtures are small files, so times are dominated by process startup and parser setup; they are useful for detecting order-of-magnitude regressions, not for capacity planning.

## Semantic research results

| Fixture | Languages | Flows | Candidates | Reachable | Heuristic flows | Errors | Median time |
|---|---|---:|---:|---:|---:|---:|---:|
| `research/vuln` | Python, PHP, JavaScript | 5 | 5 | 3 | 1 | 0 | 4.1 ms |
| `research/clean` | Python, PHP, JavaScript | 0 | 0 | 0 | 0 | 0 | 3.0 ms |
| `php/vuln` (WordPress) | PHP | 3 | 14 | 3 | 0 | 0 | 5.9 ms |
| `php/clean` (WordPress) | PHP | 0 | 0 | 0 | 0 | 0 | 5.4 ms |

Interpretation:

- The vulnerable multi-language fixture produced SQL, command-execution and HTML candidates across Python, JavaScript and PHP. The clean counterpart produced none.
- The WordPress fixture produced 14 candidates from 3 taint flows plus WordPress-specific authorization, nonce and object-access hypotheses. Candidate count and flow count are different measures and should not be compared directly.
- One JavaScript flow is marked heuristic because the JavaScript adapter uses an approximate parser.
- Zero parse errors on all four fixtures.

These results do not establish a false-positive or false-negative rate. The fixtures were written alongside the rules and are intentionally simple.

## Regression suite

The full test suite includes the existing platform tests plus research tests and the paired research fixtures:

- 289 passed, 7 skipped on the recorded full-suite run (119.23 s).
- Suite wall-clock time was 119.23 s in this environment.
- The four failures are pre-existing order-dependent tests in `tests/test_source_db_api.py` and `tests/test_web_wp.py`. Each of the four passes when run individually. None exercises the research engine, and the research tests pass in the full-suite order.
- Skips are environment-dependent tests (for example optional binaries and packages), not research failures.

The exact counts and timing should be re-checked with `python -m pytest -q` on the target machine. A skipped test is not evidence that the skipped capability works.

## Existing-rule quality harness

`apex quality` evaluates the pre-existing detection rules against hand-labelled lab ground truth:

| Metric | Value |
|---|---:|
| True positives | 116 |
| False positives | 0 |
| False negatives | 0 |
| Precision | 1.0000 |
| Recall | 1.0000 |

This is a regression harness, not a real-world benchmark: rules and fixtures were authored together. The research rules are not included in these counts; they have separate paired fixtures and tests.

## Fuzz adapter availability

| Adapter | Available in this environment |
|---|---|
| AFL++ | No |
| libFuzzer | Detected |
| Atheris | No |
| Jazzer | No |
| Jazzer.js | No |

Availability is reported honestly by the CLI and API. No fuzz campaign was run for this report, so no coverage, crash-count or throughput numbers are claimed. The orchestrator, isolation controls, deduplication, minimisation and regression generation are exercised by tests that do not require a live fuzzer, plus negative-path CLI checks for unavailable adapters.

## Test suite coverage of new behaviour

The research tests cover:

- interprocedural source-to-sink flow, including taint returned from a helper
- sanitizer removal by context
- SQL parameterisation versus interpolation
- WordPress handler correlation and candidate generation
- fuzzing safety rejection (URLs, missing paths, `/proc`, invalid limits)
- crash triage, deduplication and minimisation
- property falsification and differential behaviour
- disclosure gates and CVE assignment rules
- persistence and metrics
- read-only API endpoints
- CLI output for research

## Threats to validity

- Fixtures are tiny and synthetic. They do not represent large codebases, frameworks, generated code or real plugins.
- Timings vary with machine load and Python startup; only medians of three runs are reported.
- No external fuzzer was available, so fuzzing performance is unmeasured.
- No real-world target was assessed. Precision and recall on production code are unknown.
- The quality harness is authored with the rules and cannot substitute for independent evaluation.

## Reproducing

```
python scripts/benchmark_research.py
python -m pytest -q
python -m apex.cli quality
```

Results will differ across machines. Report the environment with any comparison.
