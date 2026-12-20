# VPI Detection Rule Specification

A VPI rule is a declarative JSON object. It describes a pattern, the observation
shape it needs, a bounded check, evidence, test fixtures and review metadata.
Rules do not contain executable code, exploit payloads or network calls.

## 1. Rule schema

Schema identifier: `apex.vpi.rule/v1`. Compatibility declares minimum APEX
version `0.14.0` and the six supported engines.

Required fields:

| Field | Meaning |
|---|---|
| `rule_id` | `VPI-<ENGINE>-<NNN>` |
| `name` | Short rule name |
| `description` | What the rule checks |
| `category` | Finding category |
| `vulnerability_class` | Pattern family label |
| `cwe` | Non-empty `CWE-*` list |
| `pattern` | Catalogue pattern key |
| `engine` | `A` to `F` |
| `detector` | Detector family name |
| `source_refs` | Public references or catalogue origin |
| `detection_conditions` | Declarative condition text |
| `required_context` | Observation bundle requirements |
| `safe_verification` | Explicit local, bounded verification statement |
| `confidence` | `high`, `medium` or `low` |
| `severity` | `critical`, `high`, `medium`, `low` or `info` |
| `false_positive_conditions` | Known limits of the check |
| `remediation` | Fix guidance |
| `test_fixtures` | At least one positive and one negative case |
| `version` | Semantic version `x.y.z` |
| `compatibility` | APEX and schema compatibility |
| `author` | Rule author |
| `review_status` | `draft`, `validated`, `pending_review`, `approved`, `rejected` or `needs_revision` |

`params` may carry detector parameters. `generated_from_patterns` and
`evidence_level` may be added by the proposal generator.

Minimal shape:

```json
{
  "schema": "apex.vpi.rule/v1",
  "rule_id": "VPI-AUTHZ-001",
  "name": "UI and API authorization mismatch",
  "description": "Detects a role whose UI capability and API decision disagree with policy.",
  "category": "vpi-authorization-check-gap",
  "pattern": "authz.ui_api_mismatch",
  "engine": "A",
  "detector": "authorization.matrix",
  "cwe": ["CWE-863"],
  "source_refs": ["APEX VPI pattern catalogue: authz.ui_api_mismatch"],
  "version": "1.0.0",
  "review_status": "approved",
  "test_fixtures": [
    {"expected": "positive", "case": {"kind": "authz.ui_api_mismatch", "data": {}}},
    {"expected": "negative", "case": {"kind": "authz.ui_api_mismatch", "data": {}}}
  ]
}
```

The example omits fields only for brevity. `validate_rule_spec` requires them
all.

## 2. Engines and coverage

There are 70 built-in approved rules: one per catalogue pattern.

| Engine | Name | Rules | Detector | Patterns |
|---|---|---|---|---|
| A | Authorization Drift Intelligence | 13 | `authorization.matrix` | UI/API mismatch, cross-tenant, IDOR, RBAC, missing function/object auth, sensitive property, stale token, revoked session, method mismatch, legacy endpoint, permission matrix, anonymous nonce |
| B | Parser and Resource Complexity Intelligence | 11 | `resource.complexity` | CPU, memory, algorithmic complexity, recursive parser, nested input, sparse arrays, expensive references, malformed media, decompression, execution budget, resource limits |
| C | Content and Trust-Boundary Intelligence | 12 | `content.pipeline` | SVG, XML, markdown, Mermaid, PDF, file upload, image, video, CSP, embeds, browser rendering, sanitizer mismatch |
| D | Protocol and Canonicalization Intelligence | 17 | `protocol.canonicalization` | IPv4-mapped IPv6, embedded/represented IPv4, IPv6 normalization, URL/scheme/host/port/proxy parsing, DNS, redirects, path/Unicode normalization, credentials, SSRF, allow-list |
| E | Business Logic and Concurrency Intelligence | 10 | `logic.state_machine` | Duplicate financial operation, idempotency, refund, workflow state, coupon, unauthorized transition, quantity pricing, repeated operation, concurrency, account recovery |
| F | Patch Regression Intelligence | 7 | `patch.regression` | Incomplete fix, boundary mismatch, component mismatch, variant detection, variant rule connection, regression coverage, original PoC reuse |

Rule IDs are assigned in the catalogue. Examples: `VPI-AUTHZ-013`,
`VPI-RES-011`, `VPI-CNT-012`, `VPI-PRO-017`, `VPI-LOG-010`, `VPI-PAT-007`.

## 3. Evaluation model

Each engine receives a rule and one observation bundle. It returns:

```json
{
  "matched": true,
  "reason": "policy expected deny but the API allowed the action",
  "evidence": [
    {"key": "authz:object", "summary": "Object authorization observation",
     "detail": "actor=... object_tenant=...; HTTP 200", "source": "synthetic://..."}
  ],
  "facts": {"status": 200}
}
```

The engines are deterministic:

- Engine A compares policy with observed status, identity, tenant, owner, role,
  credential state and returned fields. `authz.anonymous_nonce` checks that a
  nonce endpoint refuses an anonymous reused nonce.
- Engine B compares declared parser/resource budgets with observed input size,
  depth, steps, memory or time.
- Engine C compares content type, sanitizer output, render context and CSP
  policy.
- Engine D canonicalizes IPv4/IPv6/URL/path/host values with `ipaddress`,
  `urllib.parse` and Unicode NFKC. It compares the checked form with the used
  form. It never resolves or connects.
- Engine E checks state transitions, idempotency keys, operation counts,
  concurrency outcomes and workflow invariants.
- Engine F checks patch coverage: changed path, boundary, component, variant and
  PoC replay metadata. It lowers evidence to `potential_pattern`.

The scan module evaluates only active approved rules. A case declares its
pattern in `case.kind` or `case.data.pattern`. The module caps input at 500 cases
and 5 seconds. It attaches one to six evidence items to each finding.

## 4. Validation gates

`validate_rule_spec` checks required fields, schema, rule ID shape, semantic
version, engine, pattern, CWE format, review state and fixtures. It rejects
unsafe text:

- destructive commands (`rm -rf`, `mkfs`, `shutdown`, disk format);
- unbounded loops;
- executable or network-fetching markers (`curl`, `wget`, `requests.get`,
  `httpx.get`, `socket.connect`, `subprocess`, `os.system`, `eval`, `exec`);
- cloud metadata targets (`169.254.169.254`, `metadata.google.internal`).

`safe_verification` must explicitly exclude remote or unbounded behaviour.

`run_embedded_tests` executes both fixtures, computes TPR, FPR, FNR,
detection latency, evidence completeness and execution cost, and returns pass
only when the positive matches and the negative does not.

Approval needs:

1. a passing embedded test;
2. zero false positives;
3. zero false negatives;
4. state `pending_review`;
5. a human reviewer name and note;
6. a final fixture re-run on the approved version.

## 5. Lifecycle and versioning

```text
0.1.0 draft (generated from an uncovered pattern)
  -> validated
  -> pending_review
  -> human approve
  -> 1.0.0 active
  -> later approval -> 1.1.0 active, previous version inactive
```

- Published versions are never overwritten.
- The built-in 70 rules start at `1.0.0` and are marked approved.
- A new proposal is deterministic and unreviewed. It cannot run in a scan.
- The rule mirror in `detection_rules` is named `RULE_ID@VERSION`.
- All reviews, tests and events are tenant-scoped and append-only.

## 6. Fixtures

Each pattern has a local synthetic positive case and negative case. Fixtures
cover the twelve required manifestations:

- cross-tenant access;
- UI/API permission mismatch;
- IDOR;
- IPv4-mapped IPv6 bypass;
- path canonicalization;
- SVG processing;
- markdown raw HTML;
- Mermaid rendering;
- XML external entity;
- race condition;
- refund abuse;
- incomplete patch and variant.

Fixtures are safe data. They contain no working exploit and no real target.
The suite also tests wrap-around cases such as an allowed same-tenant request,
a canonical address, sanitized markdown and an idempotent operation.

## 7. Rule authoring rules

- Add a pattern to `catalog.py` with both fixtures.
- Add an engine branch only when the existing detector cannot express it.
- Use the rule ID for that pattern. Do not reuse an ID.
- Keep detection local and bounded.
- State false-positive conditions.
- Add the pattern to the source keyword map when normalization must recognize
  it.
- Run `tests/test_vpi.py`. All rules must pass.
- A human must approve any new version before it becomes active.

## 8. Limitations

- Rules match declared observation shapes. A caller must supply correct fields.
- Rules do not prove exploitability. Findings stay `POTENTIAL`.
- Engine F uses patch metadata, not automatic diff analysis.
- There is no machine-learned scoring. Prioritization uses explicit factors.
- The catalogue is finite. A new real-world class needs a new pattern and rule.
- No live lab adapter is included, so rule fixtures are synthetic only.
