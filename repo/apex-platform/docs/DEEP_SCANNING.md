# Deep scanning and application discovery (APEX 0.10.0)

APEX 0.10.0 upgrades the existing crawler, planner, browser adapter and application map. It is not a new scanner, dashboard or database. The same `ScopedClient`, scope rules, request budget, emergency stop, evidence store, findings database, verification gate and report engine remain authoritative.

The purpose of this release is to improve discovery and assessment depth without presenting elapsed time or request count as quality. Every bound is explicit, every limit is reported with a reason, and every page and endpoint in the application map comes from a recorded observation.

## Scan profiles and budgets

Profiles set defaults; the operator can override any crawl value through the existing options file. Invalid values are rejected instead of silently clamped. The scan record keeps the resolved configuration.

| Profile | Max pages | Max depth | Max endpoints | Max requests | Crawl time budget | Concurrency |
|---|---:|---:|---:|---:|---:|---:|
| `quick` | 20 | 3 | 200 | 300 | 180 s | 4 |
| `standard` | 150 | 6 | 1,000 | 1,000 | 600 s | 4 |
| `deep` | 300 | 10 | 2,000 | 1,800 | 1,200 s | 6 |
| `comprehensive` | 500 | 12 | 4,000 | 1,900 | 2,400 s | 8 |

The request ceiling is deliberately not proportional to time. A profile buys a larger bounded search space, not an unbounded request stream. `deep` and `comprehensive` also select existing active verification modules; they are not separate scanners.

Example:

```bash
apex scan https://example.org --profile deep \
  --allow-domain example.org --authorized-by "Name" --reference "ticket-123" \
  --i-am-authorized --options-file opts.json --out ./out
```

`opts.json` may set `max_pages`, `max_depth`, `max_endpoints`, `max_forms`, `max_scripts`, `max_resources`, `max_requests`, `crawl_budget_seconds`, `crawl_concurrency`, `request_timeout`, `max_sitemaps` and `sitemap_paths`. `sitemap_paths` accepts absolute URL paths only.

## Implemented discovery behaviour

### URL identity

`apex/web/urlutil.py` canonicalises URLs for deduplication. It lowercases scheme and host, removes default ports and fragments, collapses repeated slashes, sorts query parameters, removes known tracking parameters and keeps repeated meaningful parameters. It deliberately does not resolve dot segments, because path normalisation can change server-side authorization semantics. The canonical form is an identity key, not a claim that two URLs are equivalent to the application.

### HTML discovery

The crawler records links, `area` links, form actions and fields, scripts, stylesheets, images, `srcset` candidates, lazy `data-src` and `data-srcset`, media, frames, embedded objects, canonical links, alternate links, `link rel=sitemap`, pagination links (`next`, `prev`, `previous`, `first`, `last`), `<base href>`, generator metadata, meta refresh targets and security-relevant response headers. A `<base href>` is resolved against the final response URL and scope-checked before any derived request. Meta refresh is recorded as a redirect hint and is subject to the same scope and request checks.

### Sitemaps and robots

The crawler reads `robots.txt`, honours wildcard-agent disallow rules and follows declared `Sitemap` entries. It also reads configured sitemap paths and sitemap references found in HTML. Sitemap indexes are followed recursively within `max_sitemaps`; child documents and non-sitemap responses are recorded with their status and kind. Only same-origin sitemap references are queued.

Sitemap page references are capped at `max_pages * 4`. When more references exist, the crawler does not silently discard them: it records `sitemap_references`, `sitemap_pages_omitted`, `sitemap_page_reference_cap` and an omission note. The application map adds an open assumption explaining that omitted pages were not requested and their controls were not assessed.

### Bounded crawl

The crawl queue is breadth-first with a recorded depth. Concurrency is bounded by `crawl_concurrency`. Every page fetch, sitemap read and redirect hop passes through `ScopedClient`, so scope, rate limits, request budget and emergency stop are enforced before the request. Out-of-scope redirects are refused and recorded. robots-blocked URLs remain `blocked_by_robots`; discovered but unqueued URLs remain `not_visited`; failed requests remain `failed`. None of those states is treated as an observed page.

The crawler stops for an explicit reason: `max_pages`, `max_endpoints`, `max_requests`, `crawl_budget_seconds`, `max_scripts`, or no remaining work. The reason is persisted in crawl state and shown in the application map. Page counts are not derived from elapsed time.

### Duplicate content

Response bodies are fingerprinted within a bounded size. When a later page has the same fingerprint as an earlier observed page, it records `content_fingerprint` and `duplicate_of` rather than being presented as a distinct content observation. This supports identifying duplicate routes and avoids treating repeated content as additional coverage. A duplicate is still a real observed URL; only its content identity is shared.

### Redirect and navigation provenance

Each page records its discovery source (`target`, `link`, `sitemap`, `redirect`, and so on), navigation parent where applicable, sitemap parent where applicable, final URL and redirect chain. The application map distinguishes a URL hint from an observed navigation. A parent path is not presented as proof of an authorization relationship.

### Browser discovery

`apex/web/browser.py` is an optional native adapter, not a bundled browser. On import failure or launch failure it reports `available: false`, `validated: false` and `observation_status: unavailable`; no DOM or network observations are fabricated.

When Playwright is installed and Chromium launches, the adapter visits at most `max_browser_states` observed HTML pages, installs a route interceptor, checks every HTTP(S) navigation and subresource against the existing scope, aborts out-of-scope requests, and acquires every allowed request from the same shared per-target ResourceBudget used by the HTTP client. It records DOM links, forms, title, final URL, navigation status and bounded DOM length. Browser observations are additive; the HTTP crawler remains the primary discovery engine.

Important limitation: browser subresources are scope-checked and acquire from the shared budget in the route interceptor, but they do not pass through `ScopedClient`. The interceptor checks scope before budget acquisition and aborts out-of-scope or over-budget requests. Browser results are only claimed when a real engine produced them.

### Inventory-aware test dispatch

After a crawl establishes an inventory, `planning.enforcement_decision` gates test dispatch by observed asset types. A rule whose required asset type was not observed is skipped with the reason recorded in test runs. Discovery rules are exempt, because suppressing them would make the inventory permanently blind to assets they are meant to find. Operator-supplied targets, such as expected blocked segmentation endpoints, are also exempt. The plan and report state that enforcement is inventory-aware. This does not mean the scan is fully adaptive: no machine-learned prioritisation or autonomous test synthesis is implemented.

### Application map integration

The application map consumes the crawl state, pages, sitemap documents, browser observations, endpoints, findings and persisted tests. It adds pages, navigation edges, duplicate counts, sitemap counts, browser-state counts and blocked browser requests. It does not send requests. The assumption ledger reports crawl limits, sitemap omissions, unvisited URLs, robots exclusions, failed pages, absent browser observations, absent identities, absent API documents, absent source code and untested controls. Research hypotheses remain unverified and are never counted as findings.

## Request justification

Additional requests are made only for a stated discovery or assessment purpose:

| Request | Justification | Bound |
|---|---|---|
| `robots.txt` | Determine allowed paths and declared sitemaps | Once per origin, scoped |
| Sitemap documents | Find URLs not reachable by links | `max_sitemaps`, request budget |
| Page navigations | Observe content, links, forms and controls | `max_pages`, `max_depth`, request budget |
| Redirect hops | Resolve the actual resource under scope | Scoped client redirect limit |
| Stylesheets and scripts | Inventory resources and enable JavaScript/API analysis | `max_resources`, `max_scripts` |
| Duplicate-content page | Establish content identity and avoid false additional coverage | Counted as a page; no repeated testing claim |
| Browser navigations | Observe DOM state and client-side endpoints when a real engine exists | `max_browser_states`, shared per-target request budget |

No artificial delays are added. Slower scans are not described as deeper scans.

## Laboratory validation

The `deep` laboratory target contains 260 generated content pages, a sitemap index with five child sitemaps, a base-href relative-link page, pagination links, identical-content duplicate pages, a redirect, a robots-blocked path, an external link and a sitemap-only orphan. It is synthetic and was written alongside the implementation.

Observed crawl results:

- 270 pages observed, 1 robots-blocked path, 0 failures on the unrestricted profile.
- 6 sitemap documents read: one index and five URL sets.
- Base-href relative links, pagination, duplicate identity, redirect final URL and sitemap provenance are asserted by tests.
- The external link produced no out-of-scope request.
- `tests/test_deep_discovery.py` covers canonicalisation, HTML parsing, sitemap index detection, profile validation, planner enforcement, browser availability honesty, deep crawl behaviour and sitemap-omission reporting.
- Full suite after the upgrade: 350 passed, 7 skipped, 12 warnings (Python 3.14.8, SQLite). The skips are environment-dependent optional capabilities, not passes.

## Benchmark

`python scripts/benchmark_deep_scan.py --json` runs each profile three times against the same synthetic deep laboratory. It reports coverage, requests, limits and resource use with time. The measurements below are from 2026-12-19 on the development sandbox (Python 3.14.8, Linux, 50 requests/second scope limit, concurrency 8).

| Profile | Pages observed | Endpoints | Requests | Median time | Median CPU | Peak RSS | Limit |
|---|---:|---:|---:|---:|---:|---:|---|
| `quick` | 20 | 21 | 27 | 0.565 s | 0.096 s | 55.3 MB | `max_pages` |
| `standard` | 150 | 151 | 157 | 3.349 s | 0.511 s | 57.3 MB | `max_pages` |
| `deep` | 270 | 271 | 277 | 5.956 s | 0.895 s | 59.0 MB | none |
| `comprehensive` | 270 | 271 | 277 | 5.966 s | 0.890 s | 59.1 MB | none |

The `comprehensive` profile observed the same 270 pages because the synthetic laboratory contains no more reachable pages. That is a fixture limit, not evidence that comprehensive and deep are equivalent on real applications. The `quick` profile omitted 185 sitemap references beyond its 80-reference cap; that omission is recorded rather than hidden. Browser availability in this environment was false because Playwright is not installed, so no browser observations are claimed.

These are regression measurements, not real-world precision, recall or capacity claims. The fixtures were authored with the implementation, and a duration comparison without the coverage and limit columns would be misleading.

## Known gaps

- Browser execution is unvalidated without Playwright and Chromium. Client-side routing, DOM state and browser-enforced controls remain unassessed in this environment.
- Browser subresources do not pass through `ScopedClient`; they are scope-checked by the route interceptor but use a separate request bound.
- No automatic business-logic or multi-step state exploration. Destructive or business-critical forms are not submitted.
- No source-to-runtime data-flow correlation. Source presence is recorded, not linked to a verified runtime path.
- No machine-learned crawl prioritisation. Depth comes from bounded breadth-first discovery and profile budgets, not from a predictive model.
- Sitemap discovery only follows same-origin references. Cross-origin sitemap indexes are skipped rather than fetched.
- The crawler records content fingerprints for duplicate detection but does not perform semantic content clustering.
- Laboratory results do not establish real-world coverage. A missing finding still does not mean the application is secure.
