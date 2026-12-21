# APEX benchmarks

## 1. What was run in this session

- The full local test suite, including lab-based detection quality tests (`tests/test_detection_quality.py`, run as part of the suite and earlier as focused modules).
- New local detection tests: OAST SSRF integration (vulnerable vs clean lab), differential SQLi (vulnerable `/item`, `/product`, `/delay` vs clean lab), reflection contexts (raw vs encoded synthetic server), open redirect (lab vuln vs clean, synthetic chain), CORS (synthetic modes), exposure (synthetic catch-all vs real path), identity isolation and BOLA (lab vuln vs clean), insertion points, network policy and throttling.
- Repository scan (`tests/test_scan_repo.py` etc. in existing suite) exercises the scanner against its own source as data.

## 2. What was NOT run

- No real or third-party benchmark target was available or executed: OWASP Juice Shop, crAPI, WebGoat, DVWA, OWASP Benchmark, WAVSEP, bWAAP. No precision, recall, false-positive rate or scan-time measurements against those targets exist.
- No comparison with commercial or open-source scanners was performed. `docs/COMPETITIVE_GAP_ANALYSIS.md` is a capability comparison, not a benchmark.
- No PostgreSQL benchmark or concurrent scan benchmark was run.
- No browser-based benchmark (Playwright unavailable).

## 3. Lab ground truth

The lab package (`apex/lab/apps.py`) provides vulnerable and clean variants per fixture kind. Detection quality tests assert expected findings on vulnerable variants and absence on clean variants with consistent state/confidence. Current lab coverage includes SQLi error/boolean/timing, SSRF callback, XSS reflection contexts (synthetic servers), open redirect, CORS, exposure, BOLA auth, traversal and lab smuggling.

These lab results show that detection logic works on known fixtures. They do not establish real-world accuracy: fixtures are small, local, low-latency and contain no WAF, CDN, SPA framework, or false-positive decoys resembling real applications.

## 4. Reproducing local checks

```bash
cd repo/apex-platform
.venv/bin/python -m pytest -q tests/test_detection_quality.py
.venv/bin/python -m pytest -q tests/test_sqli.py tests/test_detection_upgrades.py tests/test_oast_integration.py tests/test_identity_isolation.py
.venv/bin/python -m pytest -q          # full suite; takes about 4-5 minutes
```

## 5. Required benchmark work for APEX 2.0

1. Containerised lab deployment of at least Juice Shop, crAPI, DVWA, WebGoat (or equivalents) with pinned versions, seeded users and known ground-truth labels.
2. A benchmark runner that executes profiles against those targets with fixed options, collects findings, maps them to ground truth (CWE/endpoint), and computes precision, recall, F1, findings per category and runtime.
3. Record runs in `docs/APEX_REGRESSION_RESULTS.md` (or a dedicated report) with dates, versions, commands and raw counts.
4. Repeat on clean/patched variants to measure false positives; track throttling and request budget consumption.
5. Only then tune payloads/thresholds; never tune by weakening confirmation rules silently.

Until these steps are done, APEX has local lab evidence only and cannot claim benchmark accuracy.
