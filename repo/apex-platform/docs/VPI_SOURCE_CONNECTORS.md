# VPI Source Connectors

VPI uses only official APIs and approved public feeds. A connector never bypasses
authentication, never reads private reports and never scrapes a page that
forbids it. Disabled sources make no request.

## 1. Source catalogue

The migration and `store.seed_sources` create the same catalogue for every
tenant.

| ID | Kind | Source | Default state | Credential | Default cap | Default interval |
|---|---|---|---|---|---|---|
| `nvd` | `cve` | NVD CVE API 2.0 | Enabled | `APEX_NVD_API_KEY` (optional) | 200 | 6 s |
| `cisa-kev` | `kev` | CISA Known Exploited Vulnerabilities JSON feed | Enabled | None | 500 | 6 s |
| `osv` | `osv` | OSV.dev `/v1/query` and `/v1/vulns/{id}` | Enabled | None | 100 | 2 s |
| `github-advisories` | `github_advisory` | GitHub Global Security Advisories | Enabled | `APEX_GITHUB_TOKEN` (optional) | 100 | 2 s |
| `hackerone` | `hackerone` | HackerOne official Hacktivity API | Disabled | `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN` | 50 | 10 s |
| `cert-cc` | `cert_rss` | CERT/CC Vulnerability Notes Atom feed | Enabled | None | 50 | 10 s |
| `research-rss` | `research_rss` | Operator-approved public research feeds | Disabled | None | 50 | 10 s |
| `vendor-rss` | `vendor_rss` | Operator-approved vendor advisories | Disabled | None | 50 | 10 s |
| `sample` | `sample` | Local synthetic sample fixture | Enabled | None | 100 | 0 s |

`generic-json` also exists for an operator-configured HTTPS JSON endpoint. It is
not in the seed catalogue and must be configured deliberately.

The source record stores `terms_url`, `license` and `attribution`. Connector
records carry attribution and a source URL. Keep those fields when exporting
data.

## 2. Connector behaviour

### NVD

- `GET https://services.nvd.nist.gov/rest/json/cves/2.0`.
- Sends `resultsPerPage` capped at 200.
- Supports `since` as `lastModStartDate`; NVD limits the range to 120 days.
- Uses an API key from `APEX_NVD_API_KEY` or source config. The default interval
  is 6 seconds without a key and 0.7 seconds with one.
- Extracts CVE ID, English description, CVSS v4/v3.1/v3.0/v2 score and vector,
  CWE IDs, CPE products and references.
- Evidence level: `confirmed_vulnerability`.

### CISA KEV

- `GET` the public KEV JSON feed.
- Extracts CVE, name, description, vendor/product, required action, CWE, date,
  ransomware flag and notes.
- `since` filters on `dateAdded`.
- Evidence level: `confirmed_vulnerability`.

### OSV

- Needs `config.packages`, a list of `{ecosystem, name, version?}` objects.
- Caps the list at 20 packages and the result at 100.
- POSTs `/v1/query`, then GETs `/v1/vulns/{id}` for details.
- Extracts ID, aliases/CVE, affected packages, CVSS, CWE, references and dates.
- Does not crawl the OSV database.
- Evidence level: `confirmed_vulnerability`.

### GitHub Advisories

- Uses the REST advisories endpoint with API version `2022-11-28`.
- Caps `per_page` at 100 and supports a `published` date range.
- Uses `APEX_GITHUB_TOKEN` or source config when present.
- Extracts GHSA ID, CVE, CWE, summary, description, severity, CVSS, packages and
  references.
- Evidence level: `confirmed_vulnerability`.

### HackerOne

- Uses the official API only.
- Requires both `HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN`.
- Stays disabled by default. It is enabled only after the operator accepts the
  terms and supplies credentials.
- Reads public disclosed reports only. It skips any report without
  `disclosed_at`, or with a substate other than `disclosed`.
- Does not request private reports, private programs or non-public data.
- Bounty amount is not ingested, so it cannot bias prioritization.
- Evidence level: `research_hypothesis`.

### CERT/CC and RSS/Atom feeds

- Fetch up to 10 operator-approved feed URLs per run.
- Accept Atom `entry` and RSS `item` elements.
- Reject XML with a DOCTYPE or ENTITY declaration to prevent entity expansion.
- Reject responses over 2,000,000 characters after decode and over the global
  8,000,000-byte response cap.
- Extract title, summary, date, link, CVE and CWE.
- CERT/CC is `confirmed_vulnerability`. Research and vendor feeds are
  `research_hypothesis`.

### Synthetic sample

- Reads `apex/lab/fixtures/vpi/intel_sample.json`.
- Marks every record `synthetic = true`.
- Used for local tests and demonstrations. It is not real intelligence.

## 3. Controls

| Control | Behaviour |
|---|---|
| Source allow-list | API ingest accepts catalogue IDs only. A URL cannot be supplied per request. |
| Enabled switch | `get_connector` sets `enabled` from the row; `_request` refuses a disabled source. |
| Credential gate | Missing HackerOne credentials raise `ConnectorUnavailable`. The API returns 409 with a source-specific message. |
| Offline mode | `ConnectorContext.offline` refuses all requests. Tests assert this. |
| Rate limit | Per-source interval with injectable sleep for tests. |
| Redirects | HTTP client uses `follow_redirects=False`. |
| Timeout | 20 seconds per request. |
| Size cap | 8,000,000 bytes per response. |
| Error handling | 401/403 -> unavailable; 429 -> rate limit error; other 4xx/5xx -> error event. |
| User agent | `APEX-VPI/1.0 (authorized security research aggregation)`. |
| Attribution | Stored per source and copied to records. |
| XML safety | DOCTYPE/ENTITY rejected before parsing. |
| Fixed endpoint | Generic JSON requires an operator-set `https://` base URL. |

## 4. Operator commands

```bash
# List the tenant source catalogue.
apex vpi sources --tenant default

# Declare OSV packages.
apex vpi configure osv --config '{"packages":[{"ecosystem":"PyPI","name":"example"}]}'

# Add two approved feeds.
apex vpi configure research-rss --config '{"feeds":["https://example.org/security.atom"]}'

# Enable the HackerOne source after credentials and terms are in place.
apex vpi configure hackerone --enable

# Ingest at most 25 records.
apex vpi ingest nvd --limit 25
```

Credential values go in environment secret storage. Do not put them in source
config JSON, a repository or a chat message.

## 5. Normalization after fetch

All connectors return a common record. `normalize_record` then:

1. extracts CWE IDs from structured fields and text;
2. selects the most specific keyword pattern, else a CWE map, else a default;
3. maps the pattern to an engine and root-cause family;
4. creates a stable pattern ID per family;
5. labels the derived root cause `reported_summary_unverified`;
6. stores products, references, and severity.

A connector failure creates an ingest event. It does not stop other sources.

## 6. Limitations

- Connector tests use mocked HTTP responses. No live source call is part of the
  test suite. Live APIs can change schema or limits, so run a small live ingest
  with an operator account before production use.
- OSV needs a package list. There is no whole-database sync.
- Feed discovery is manual. Operators must check each feed license and robots
  policy.
- The HackerOne connector covers public Hacktivity only. It is not a complete
  public-report search.
- NVD date ranges are limited by the NVD API. Use several bounded windows for a
  large backfill.
- There is no background scheduler. Ingestion is operator- or API-triggered.
- A disabled source returns a clear error but is not hidden from the operator.
