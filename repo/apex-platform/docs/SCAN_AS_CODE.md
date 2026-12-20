# Scan as code

A scan is described by a versioned document (`apiVersion: apex.scan/v1`) in YAML or JSON. The same resolver, planner and launcher serve the CLI, the API and the dashboard, so all three show the same plan and enforce the same limits. JSON Schema: [schemas/apex-scan-v1.json](schemas/apex-scan-v1.json) (`apex config schema`).

## Quick start

```bash
apex init --path apex.yaml --policy standard --target https://app.example.org/ \
  --allow-domain app.example.org --authorized-by "Jane Doe" --reference ENG-42
# an accountable person sets authorization.confirmed: true in the file
apex config validate apex.yaml
apex config explain apex.yaml          # every effective value and the layer that set it
apex scan --config apex.yaml --plan    # dry run: no DNS, no sockets, no requests
apex scan --config apex.yaml           # launch; stores a manifest
apex manifest <scan_id> --verify       # reproducibility and drift check
apex pause <scan_id>; apex resume <scan_id>; apex throttle <scan_id> 1.5
```

## Document sections

metadata (id, version, level organization|team|project|engagement), extends, policy, target, authorization, scope (allow/exclude domains and CIDRs, ports, mode, max_rps, max_concurrency, max_requests_per_target), modules (enabled, disabled, settings), rules (include/exclude by ids, domains, categories, modes, intrusiveness, tags), budgets, target_control (include/exclude URL patterns, path prefixes, allowed methods, never_submit, user agent, sitemap seeds), schedule (windows, blackouts), labels. Unknown keys are rejected.

## Inheritance

`extends` accepts `builtin:<policy>`, `saved:<id>[@version]` and (CLI only) `file:<path>`. A child may narrow its parent and never widen it. Violations are reported together, each naming the layer and the ceiling:

- allow lists must be covered by the parent; mode, rate, concurrency, request and page budgets cannot exceed the parent;
- enabled modules and HTTP methods must be a subset of the parent's;
- URL include patterns and path prefixes must be provably narrower (otherwise refused);
- excludes, never-submit patterns and disabled modules accumulate; rule selectors and time windows combine with AND.

Policies are defaults, not ceilings. Ceilings come only from layers. The effective mode defaults to the highest mode the policy's rules need (excluding laboratory and authenticated-audit rules), derived from the rule registry.

## Policies

`passive-only`, `quick`, `standard`, `deep`, `comprehensive`, `ci-fast`, `compliance-mapping`, `api-only`, `wordpress-assessment`, `source-only`, `network-only`, `cloud-review`, `research-lab`, `custom`, plus the older profile names (`passive`, `recon`, `web`, `wordpress`, `full`, `source`, `research`, `nuclei`, `edge`, `active`). `apex config presets` lists modules and required mode.

## Example: organization baseline and engagement

```yaml
# org.yaml
apiVersion: apex.scan/v1
kind: ScanConfig
metadata: {id: org-baseline, level: organization, version: 1.0.0}
scope: {allow_domains: [example.org], include_subdomains: true, mode: SAFE_ACTIVE, max_rps: 5, max_requests_per_target: 1000}
budgets: {max_pages: 100}
target_control: {exclude_url_patterns: ["*/logout*"], never_submit: ["*/checkout*"]}
---
# engagement.yaml
apiVersion: apex.scan/v1
kind: ScanConfig
metadata: {id: eng-1, version: 1.0.0}
extends: ["file:org.yaml"]
policy: standard
target: https://app.example.org/
authorization: {authorized_by: Jane Doe, reference: ENG-42, confirmed: true}
scope: {allow_domains: [app.example.org], mode: SAFE_ACTIVE, max_rps: 2}
budgets: {max_pages: 50}
rules: {exclude: {tags: [wordpress]}}
```

Raising `max_rps` to 20 in the engagement fails validation: `scope.max_rps: 20.0 exceeds the parent ceiling 5.0`.

## Dry-run planning

`apex scan --plan`, `POST /api/config/plan` and the dashboard Dry-run button call the same function. It uses only the resolved configuration and the static registry. A test patches socket connect and name resolution to fail and verifies the plan still succeeds. The plan lists modules in order, per-rule decisions (will attempt, skipped by selection, module not selected, no module, blocked by mode), request ceilings, rate-derived minimum duration, schedule evaluation, and a hash. Request counts are ceilings. Discovery-dependent work cannot be predicted and is not predicted.

## Manifests

Every launched scan stores a manifest: configuration and plan hashes, layers, effective configuration, scope, authorization attestation, seeds, modules, tool and dependency versions, registry version and a SHA-256 fingerprint for every selected rule. `apex manifest --verify` and `GET /api/scans/{id}/manifest?verify=true` report drift. Scans created before 0.12.0 have no manifest.

## API

`GET /api/config/schema`, `GET /api/config/presets`, `POST /api/config/{validate,explain,plan}`, `GET|POST /api/configs`, `GET /api/configs/{id[@version]}`, `POST /api/scans/from-config`, `GET /api/scans/{id}/control`, `POST /api/scans/{id}/{pause,resume,throttle}`, `GET /api/scans/{id}/manifest`, `GET /api/modules/{id}/settings`, `GET /api/module-control`. Request bodies accept either a parsed `document` or raw `text` (parsed by the hardened loader). The API refuses `file:` parents and settings that need server paths (`source_paths`, `artifacts`). The pre-existing `POST /api/scans` and its option allow list are unchanged.

## Dashboard

`#/builder` (scan builder), `#/modules` (status classes, runtime availability) and `#/modules/<id>` (typed settings forms, safety and limitations), the Live tab (pause, resume, throttle) and the Manifest tab on scan detail. The builder enables Launch only after a successful dry run of the current text, and the backend re-checks scope, authorization and time windows at launch.

## Limits to know

- Saved configuration versions are immutable; bump `metadata.version`.
- Time windows are checked at launch only; use `budgets.max_duration_seconds` to bound run time.
- There is no declarative rule language yet (`apex rule lint/test` do not exist) and no language/framework rule selectors.
- Configuration has no secret fields; test identities for authorization checks stay in the CLI options file.
