# Source code intelligence (APEX 0.9.0)

Source code intelligence is a native APEX capability. It uses the existing scan
orchestrator, project and asset records, findings database, evidence sealing,
verification policy, reporting engine, dashboard, API and audit log. It does not
create a second scanner, database, dashboard or reporting application.

## What is implemented

| Capability | Status | Notes |
|---|---|---|
| Local source intake | Implemented | `apex scan --profile source` or `apex source` commands; paths must be supplied by the operator. |
| Language and framework inventory | Implemented | Python is fully parsed. PHP, JavaScript and TypeScript use the existing approximate semantic adapters. Other languages are inventoried only. |
| File indexing and hashing | Implemented | Every file record carries path, language, size, line count, digest, parser status and analysis state. |
| Python AST analysis | Implemented and tested | Rules `SRC-BUG-001`, `SRC-BUG-002`, `SRC-BUG-003`, `SRC-SEC-002`, `SRC-SEC-003` are validated on paired vulnerable and clean fixtures. |
| Incremental analysis | Implemented | Unchanged Python AST facts are reused; importers of changed files are marked affected and re-analyzed. Cross-file semantic flow still evaluates the full unit. |
| Call graph | Implemented with limits | Unique local symbol names resolve. External, dynamic and ambiguous calls remain explicitly unresolved. |
| Data-flow graph | Implemented with limits | Shared semantic engine records source, transform, call and sink hops. A flow is a static research observation, not a confirmed vulnerability. |
| Bug genealogy | Implemented | Findings sharing an identical recorded root-cause key are grouped as a review aid. Locations are preserved; findings are not merged. |
| Dependency inventory | Implemented | Requirements and lockfile entries are recorded. Known-vulnerability correlation remains the existing SCA/OSV path. |
| Source findings in the normal findings database | Implemented | Source findings use the ordinary `Finding`, `Evidence`, verification and review flow. |
| Reporting | Implemented | JSON, Markdown, HTML, SARIF and PDF include a Source code intelligence section and per-finding source location where recorded. |
| API | Implemented | Read-only project, snapshot and file endpoints plus a re-analysis endpoint restricted to an already-registered root. |
| Dashboard | Implemented | The exact `SOURCE CODE INTELLIGENCE` section shows inventory, files, diagnostics, findings, dependencies, call graph, data-flow paths, genealogy, fix-verification limits, scan history and a read-only source navigator. |
| CLI | Implemented | `apex source projects`, `history`, `show`, `diff` and `reanalyze`. |
| Live file watching or IDE integration | Not implemented | No watcher or IDE service is bundled. Incremental re-analysis is operator-triggered. |
| Runtime correlation | Not implemented | No source-to-runtime path is claimed. |

## Evidence and status rules

- Static analysis never confirms a vulnerability. All source security rules use
  the `STATIC` policy and remain `POTENTIAL` or `INFORMATIONAL`.
- Each finding retains file, line, column where available, function, parser,
  rule, root-cause key, call chain and data-flow path where recorded.
- Missing values are reported as not recorded. They are not filled by inference.
- A clean analysis is not proof that the code is secure. Coverage, skipped files
  and parse errors remain visible.
- Source findings are never presented as runtime exploitation.

## Validated fixtures

The vulnerable fixture produces five source findings:

- `SRC-BUG-001` mutable default at `service.py:14`
- `SRC-BUG-002` unreachable statement at `service.py:21`
- `SRC-SEC-003` insecure temporary file at `service.py:26`
- `SRC-SEC-002` security decision in an assert at `service.py:30`
- `SRC-BUG-003` swallowed exception at `service.py:37`

The clean fixture produces no source defect findings. A second incremental scan
reuses unchanged files and preserves the recorded findings. These are regression
checks on small synthetic fixtures, not a real-world precision or recall claim.

## Commands

```bash
apex scan --help                         # profile source is available to the CLI
apex source projects
apex source history <project-key>
apex source show <snapshot-id>
apex source diff <old-snapshot> <new-snapshot>
apex source reanalyze <project-key>
```

The API never accepts an arbitrary server path. `POST
/api/source/projects/{id}/reanalyze` works only for a root already registered in
the source-project table, and file viewing is limited to paths in the recorded
snapshot under the stored root.

## Known limits

- PHP and JavaScript/TypeScript analysis is approximate and marked as such.
- No support is claimed for languages that are only inventoried.
- Dynamic dispatch, reflection, generated code, runtime includes and framework
  configuration are not modelled.
- Dependency inventory does not itself assert a vulnerable version.
- The source navigator is read-only and capped at 2 MB per file.
- PNG diagrams and browser-executed code views are not implemented.
