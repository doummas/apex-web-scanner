# VPI Architecture

Vulnerability Pattern Intelligence (VPI) is a subsystem inside APEX. It is not a
separate application. It turns public vulnerability intelligence into reviewed,
versioned detection rules, then runs those rules during normal APEX scans when a
scan supplies safe observation bundles.

## 1. Goals

- Normalize public vulnerability reports into one common pattern model.
- Correlate different classifications that share a root cause.
- Convert uncovered patterns into versioned rule proposals.
- Validate every rule with positive and negative fixtures.
- Require a named human reviewer before a rule becomes active.
- Attach evidence to findings through the existing APEX finding path.
- Keep tenant data isolated.
- Make no network request from a detection rule.
- Use no AI model at scan time.

## 2. Position in APEX

```text
Public sources                APEX scan
(NVD, CISA KEV, OSV,           (authorized target,
GitHub, CERT, RSS,             options.vpi_cases,
HackerOne public API)          api_authz observations)
        |                              |
        v                              v
+-------------------+          +-------------------+
| Source connectors |          | VPI scan module   |
| (network, bounded)|          | (offline rules)   |
+---------+---------+          +---------+---------+
          |                              |
          v                              v
+-------------------+          +-------------------+
| Normalization     |          | Active, approved  |
| and correlation   |          | rule versions     |
+---------+---------+          +---------+---------+
          |                              |
          v                              |
+-------------------+                     |
| Reports, patterns,|                     |
| relationships     |                     |
+---------+---------+                     |
          |                               |
          v                               |
+-------------------+    human gate       |
| Gap analysis and  |---------------------+
| rule proposals    |  approve / reject
| validate -> submit|                     |
+---------+---------+                     |
          |                               |
          v                               v
+-------------------+          +-------------------+
| Rule versions,    |          | APEX Finding +    |
| tests, reviews    |          | evidence + link   |
+-------------------+          +-------------------+
```

The scanner registers `vpi` as a normal module. The full, deep and comprehensive
profiles include it. It is optional and uses shared context from the `api_authz`
and `appmap` modules when available.

## 3. Components

| Component | Path | Responsibility |
|---|---|---|
| Schema | `apex/migrations/0010_vpi.sql` | 11 additive tables with `tenant_id` |
| Model constants | `apex/vpi/models.py` | Engines, severities, states, evidence levels |
| Pattern catalogue | `apex/vpi/catalog.py` | 70 patterns, fixture builders, CWE map |
| Engines | `apex/vpi/engines.py` | Six deterministic evaluators and embedded test runner |
| Rule format | `apex/vpi/rules.py` | Required fields, safety checks, built-in seed rules, versions |
| Normalization | `apex/vpi/normalize.py` | Common record shape, pattern choice, root-cause family |
| Connectors | `apex/vpi/connectors.py` | Official APIs and approved feeds only |
| Store | `apex/vpi/store.py` | Tenant-scoped persistence, read models, graph, overview |
| Pipeline | `apex/vpi/pipeline.py` | Ingest, normalize, gap analysis, validation, review, run, monitor |
| Scan module | `apex/vpi/scanner.py` | Active rules to APEX findings and evidence links |
| API | `apex/vpi/routes.py` | `/api/vpi/*` endpoints |
| UI | `apex/api/static/vpi.js` | `#/vpi` workspace using persisted API data |
| CLI | `apex/cli.py` | `apex vpi ...` operator commands |
| Sample data | `apex/lab/fixtures/vpi/intel_sample.json` | Local synthetic records only |

## 4. Data flow

### 4.1 Ingestion

1. An operator selects a source from the source catalogue.
2. A connector fetches a capped response from an official API or an approved
   Atom/RSS feed. Rate limits, timeouts, size limits and redirect policy apply.
3. Each record is stored once per `(tenant_id, source_id, external_id)`.
4. Discovery and errors create pipeline events. The raw source response is not
   trusted as a technical fact.

### 4.2 Normalization and correlation

`normalize_record` builds one common shape. It chooses a specific detection
pattern from text keywords first, then from CWE. This lets cross-tenant access,
IDOR and UI/API mismatch stay distinct even when all three carry CWE-639 or
CWE-863. Patterns then group into six root-cause families, so related
classifications connect to one pattern and one graph neighborhood.

All derived root-cause text is marked `reported_summary_unverified`. It is a
hypothesis. Normalization never upgrades a summary to a confirmed fact.

### 4.3 Rule proposal and approval

1. Gap analysis compares normalized patterns with active rule IDs.
2. Each uncovered pattern creates at most one open proposal. No AI is used. The
   proposal is built from the reviewed catalogue template at version `0.1.0`.
3. Validation checks the rule schema, scans for unsafe content, and runs the
   embedded positive and negative fixtures. Results are persisted.
4. Submission is refused unless a passing test exists. It moves the proposal to
   `pending_review`. Automation stops there.
5. A human reviewer must give a name and a note. The reviewer name cannot be an
   automated actor. Approval needs zero false positives and zero false negatives.
6. Approval publishes an immutable version. The first human-approved version is
   `1.0.0`; later revisions increment the minor part. The previous version is
   deactivated, not deleted.
7. The new version is mirrored into the existing `detection_rules` table as
   `RULE_ID@VERSION`.

### 4.4 Scan execution

`apex/vpi/scanner.py` collects cases from:

- `ctx.options["vpi_cases"]` (CLI or API scan options);
- `ctx.shared["vpi_cases"]` (an earlier module);
- existing `authorization_observations` from `api_authz`, adapted to Engine A.

It evaluates only active, approved rules. Limits are 500 cases and a 5 second
rule budget. A match creates a normal APEX `Finding` with state `POTENTIAL`, one
to six evidence items, the rule version, the pattern and a limitations note.
The finding goes through the usual verification gate, checkpoint and report
path. `vpi_finding_links` records the finding-to-rule-to-pattern link and an
evidence hash. No network request occurs in the rule path.

### 4.5 API and UI

The `/api/vpi/*` API exposes overview, reports, patterns, graph, sources,
ingest, analyze, proposals, rules, tests, runs, monitor, findings, history,
prioritization and rule execution. All reads and writes use the tenant from
`X-VPI-Tenant`; the default is `default`. The API uses the existing APEX
authentication dependency.

The UI at `#/vpi` shows persisted counts, reports, patterns, proposals, rules,
tests, source state, history and a relationship graph. It has actions for
ingest, analyze, validate, submit and review. It does not use mock data.

## 5. Evidence model

- `confirmed_vulnerability`: official advisory or catalogue data.
- `research_hypothesis`: public research, derived root cause, or a rule
  observation that needs review.
- `potential_pattern`: pattern-level hypothesis. Engine F (patch regression)
  stays at this level.
- A VPI rule finding is always `POTENTIAL`. `VPI-CASE-001` has
  `P(can_confirm=False)`, so a match cannot auto-confirm.
- Evidence items carry key, summary, detail and source. The embedded suite
  reports evidence completeness for every matched positive case.

## 6. Isolation and safety boundaries

- Every VPI table has `tenant_id`, and every query filters on it.
- Source catalogue rows are seeded per tenant.
- Built-in rules are seeded per tenant.
- API reads and mutations validate the tenant token.
- Connectors accept only a catalogue source ID from the API. A caller cannot
  point a connector at an arbitrary URL.
- Connectors use fixed operator configuration. They reject disabled sources,
  missing credentials, offline mode, HTTP 401/403/429, oversized responses,
  XXE/DOCTYPE XML and non-HTTPS generic JSON endpoints.
- Rules are declarative JSON. Validation rejects destructive commands,
  unbounded loops, executable/network markers and cloud metadata targets.
- No private HackerOne data, authentication bypass, uncontrolled denial of
  service, real financial operation or internal/metadata target is used.

## 7. Limitations

- Detection rules evaluate observations. They do not discover observations by
  themselves. A scan must supply cases or collect authorization observations.
- There is no live VPI lab adapter in this delivery; the lab adapter is an
  extension point. Tests use local synthetic fixtures.
- Connector tests use mocked HTTP responses. Live source schemas can change and
  need an operator smoke test before production use.
- The UI was checked in a browser at desktop and mobile widths for the main
  tabs, sample ingest, filters and graph. It has no automated browser suite.
- Tenant selection uses one header token after normal API authentication. It is
  not a per-user tenant mapping.
- The pattern catalogue has 70 reviewed seed rules. Coverage percentages refer
  to this catalogue only, not to all real-world vulnerability classes.
