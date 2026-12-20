# VPI Security Review

Scope: `apex/vpi/`, the VPI schema, API routes, scan module, CLI commands and
UI workspace. Review date: December 2026. This is a design and code review, not
a penetration test of a deployed system.

## 1. Security objectives

1. Keep tenant data separate.
2. Make no unauthorized network request and no request to internal or cloud
   metadata targets.
3. Do not access private HackerOne reports or bypass authentication.
4. Do not run uncontrolled denial-of-service tests or resource-exhausting
   payloads.
5. Do not execute untrusted content or rules.
6. Do not let an automated actor publish a detection rule.
7. Keep findings at `POTENTIAL` until a human reviews the evidence.
8. Keep secrets out of stored rules, source config and logs.

## 2. Trust boundaries

| Boundary | Input | Trust |
|---|---|---|
| Internet -> connector | Official API/feed responses | Untrusted data; size, schema and XML checks |
| Source config -> connector | Operator JSON | Trusted operator input; still parsed and bounded |
| API client -> `/api/vpi/*` | Tenant header, JSON bodies | Authenticated by existing APEX dependency; tenant token validated |
| Rule proposal -> publication | Rule JSON, fixtures | Untrusted until schema validation, fixtures and human review |
| Scan -> VPI module | Observation bundles | Untrusted data; bounded, no execution |
| VPI -> APEX findings | Evidence and metadata | Normal finding gate applies |
| UI -> API | Browser requests | Same-origin APEX session; input encoded by the UI |

## 3. Controls

### 3.1 Tenant isolation

- All 11 VPI tables have `tenant_id`; all store queries filter on it.
- `vpi_sources` has a composite primary key `(tenant_id, id)`.
- Per-tenant seeding creates independent source and rule rows.
- The API resolves the tenant through `tenant_of`, which validates a single
  token and defaults to `default`.
- The service-layer test creates two tenants and checks isolation of reports,
  patterns, proposals, rule tests, events, rules and overview counts.
- API tests check that a second tenant cannot read the first tenant's data.

### 3.2 Connector and network safety

- API ingest accepts only a source ID from the catalogue. The request cannot
  supply an arbitrary URL.
- A disabled source refuses every request. The API reports a source-specific
  409 instead of contacting it.
- HackerOne needs both credentials and stays disabled by default. Only public
  disclosed reports are accepted. Private or non-disclosed reports are skipped.
- Offline mode refuses all connector traffic. Tests assert this.
- HTTP redirects are disabled, the timeout is 20 seconds and responses are
  capped at 8 MB.
- HTTP 401/403, 429 and other errors become explicit connector errors.
- Feed XML rejects DOCTYPE and ENTITY before parsing, which blocks entity
  expansion. Oversized XML is rejected.
- Generic JSON requires an operator-set HTTPS URL. It is not reachable through
  per-request input.
- No connector targets an internal address or metadata service.

### 3.3 Rule safety

- Rules are data. There is no `eval`, dynamic import or subprocess in the
  engine path.
- Validation rejects destructive commands, unbounded loops, executable/network
  markers and cloud metadata targets.
- `safe_verification` must explicitly state local, bounded limits.
- Detection functions use bounded string and list truncation. The scan path
  caps cases at 500 and evaluation at 5 seconds.
- Rules run only if active and approved. A draft or proposal can never run.
- A proposal test failure blocks submission. Approval needs zero FP and zero FN.
- Review requires a human name and note; known automated reviewer names and
  short names are refused.
- Published versions are immutable; the old version is deactivated, not
  overwritten.
- A finding never auto-confirms: `VPI-CASE-001` has `can_confirm=False`.
- Evidence is hashed into `vpi_finding_links`.

### 3.4 Input handling

- API models use typed request bodies for ingest, analyze, review and run.
- Source IDs are looked up in the catalogue.
- Tenant values are length-limited in the scanner and validated in the API.
- Rule IDs, versions, CWEs and fixture shapes are validated.
- The UI uses text content and escaped attributes for API data. It does not
  inject unescaped remote HTML into the page.
- Connector responses are parsed as JSON or hardened XML. A parse error is
  reported, not executed.

### 3.5 Secrets and data handling

- NVD, GitHub and HackerOne credentials come from environment variables or
  source config. No credential is written to a rule, a report or a test.
- HackerOne bounty amounts are not ingested.
- Attribution and license fields are kept with the source.
- No private or customer data is needed by the source connectors.

## 4. Threat review

| Threat | Result | Control or test |
|---|---|---|
| Cross-tenant data read | Mitigated in service and API layer | Tenant isolation test, API tenant-header test |
| SSRF through source URL | Mitigated | Catalogue-only source IDs, fixed base URLs, HTTPS generic JSON, no redirects |
| Request to cloud metadata | Mitigated in rule validation and detection fixtures | Metadata markers rejected; no connector target is user-supplied |
| Private HackerOne access | Mitigated | Credentials required, public disclosed-only filter, disabled default |
| XXE / entity expansion | Mitigated | DOCTYPE/ENTITY rejection and size cap; test |
| Oversized response | Mitigated | 8 MB response cap, feed text cap, result caps |
| Uncontrolled DoS test | Avoided by design | Rules read bounded observations; no payload execution |
| Automated rule publication | Mitigated | Human reviewer gate and approval state checks; tests |
| False rule activation | Mitigated | Positive/negative fixtures, zero FP/FN approval gate |
| Stored rule code injection | Mitigated | Declarative JSON, unsafe marker rejection |
| Evidence tampering | Partly mitigated | Evidence key/summary/detail/source and SHA-256 link; no signature |
| Secret leakage in logs/events | Low risk | Events store IDs and counts, not credential values |
| XSS in VPI workspace | Low risk | UI renders text with escaping; no raw HTML from API data |
| Resource exhaustion in scan | Mitigated | 500-case cap, 5-second budget, truncated fields |

## 5. Tests that support this review

- `test_tenant_isolation_service_layer` creates two tenants and checks all read
  models.
- `test_api_workspace_workflow_uses_persisted_data` checks tenant-scoped API
  reads and the human review workflow.
- `test_api_ingest_source_catalogue_cannot_be_pointed_at_arbitrary_url` checks
  the source allow-list.
- `test_hackerone_connector_requires_credentials_and_skips_private` checks the
  credential gate and public-only filter.
- `test_feed_xml_entities_are_rejected_and_offline_mode_refuses_network` checks
  XXE rejection and offline mode.
- `test_engine_d_never_contacts_restricted_service_for_verification` checks the
  rule path.
- `test_engines_are_offline_and_do_not_use_network` blocks network calls.
- `test_failed_fixture_blocks_submission_and_approval` and
  `test_approval_requires_pending_review_state` check the review gate.
- `test_rule_validation_rejects_unsafe_or_incomplete_rules` checks unsafe rule
  content.
- `test_vpi_module_runs_in_real_scan_lifecycle_and_links_evidence` checks
  evidence and the finding link.

## 6. Residual risks

1. **Tenant header trust.** A caller who can pass the API authentication and set
   `X-VPI-Tenant` can select a tenant. Deployments must restrict this header to
   trusted operators or map it from an authenticated principal. There is no
   per-user tenant table in VPI.
2. **No evidence signature.** The evidence hash detects change but is not signed.
   An attacker with database write access can replace both data and hash.
3. **No rate limiter on VPI API mutations.** Operators rely on the existing API
   gateway and authentication. Review and ingest can be repeated.
4. **Live connectors are not tested.** Tests use mocked HTTP. Vendor schema or
   policy changes can cause live failures.
5. **XML parser dependency.** The code rejects DTD/ENTITY and caps size, but the
   standard library parser is still used. Keep Python patched.
6. **No sandbox for future lab adapter.** A future adapter that collects live
   observations must enforce authorization scope and its own resource limits.
7. **Frontend browser check is manual.** The main tabs, inputs and graph were
   used in a browser without errors, but there is no automated browser or
   accessibility security suite.
8. **SQLite only.** Concurrency and file permissions depend on deployment. Use a
   database with proper access control in production.
9. **No secret scanning hook.** Secrets are read from the environment, but the
   repository has no automated secret scanner in this delivery.

## 7. Deployment requirements

- Put the API behind the existing authenticated APEX boundary.
- Restrict who can set `X-VPI-Tenant`.
- Store NVD, GitHub and HackerOne credentials in environment secret storage.
- Set `enabled = 1` for HackerOne only after accepting its terms.
- Run with network egress rules that deny internal ranges and metadata
  addresses, as defence in depth.
- Keep Python and dependencies patched.
- Back up `vpi_rule_versions`, `vpi_rule_reviews`, `vpi_rule_tests` and
  `vpi_finding_links`; they are the audit trail.
- Review new rules with a named human. Do not automate approval.

## 8. Conclusion

The implementation meets the stated safety requirements in code and in tests.
The main deployment risk is the trusted tenant header. The main unverified area
is live connector behaviour. No test or review found an authentication bypass,
an arbitrary URL fetch path, private HackerOne access, or a rule path that sends
network traffic.
