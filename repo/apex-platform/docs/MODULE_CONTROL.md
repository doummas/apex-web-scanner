# Module control centre

0.12.0 update: the centre now shows backend status classes and runtime availability (`GET /api/module-control`) and each module has a detail page with typed settings (`#/modules/<id>`). The paragraph below describes the original 0.11.0 catalogue, which remains.

The module control centre is a read-only view inside the existing APEX dashboard. It answers a narrow question: what does each registered module actually execute, and what does it not do? It does not configure modules, change scan profiles or start a scan.

## Backend catalogue

`GET /api/modules` reads the live module registry and profile sets. For every registered module it returns:

| Field | Meaning |
|---|---|
| `id` | registry module identifier |
| `kind` | execution class such as live web, live network, optional live web, local source analysis, offline configuration review, derived analysis or lab-only active research |
| `capability` | short description of what the module does |
| `limitations` | explicit non-capabilities recorded by the backend |
| `depends_on` | required module dependencies |
| `optional_deps` | optional dependencies whose absence must be reported as unavailable |
| `profiles` | scan profiles that include the module |

The response also includes profile definitions, registry test counts by domain and this note: catalogue tests are not functional scanners; module kind distinguishes live, optional, offline and lab-only execution.

The catalogue does not probe module availability by launching it. For example, the browser module records that browser observations are only claimed when Playwright and Chromium are available, and the Nuclei module records that an absent external dependency must be reported as unavailable. A capability description is not evidence that the optional dependency was present during a scan.

## Dashboard view

The `#/modules` route shows:

- counts of registered modules, live capability, optional or lab-only modules and profiles;
- an execution-transparency callout;
- free-text filtering over module, capability, limitation, dependency and profile names;
- an execution-kind filter;
- a table of module, kind, capability, limitations and profiles;
- declared module dependencies;
- registry test counts by domain, explicitly labelled as catalogue entries rather than proof of execution.

The view loads backend data only. It does not invent a module inventory, availability result or execution count. At the time of the 0.11.0 validation, the local registry returned 19 modules and 14 distinct profiles; those numbers describe that installation, not every deployment.

## Relationship to scans and budgets

The catalogue is descriptive. Actual execution is recorded per scan in module state and test results. Outbound HTTP and optional browser traffic acquire from the shared per-target `ResourceBudget`; the catalogue does not change that accounting. A module described as live is still bounded by scope, authorization mode, rate limits, request budget and scan profile.

## Honest limits

- The catalogue reflects code registration and declared profile membership, not whether a module can run in the current environment.
- Optional dependencies are described, not tested by opening the page.
- A module limitation is not a complete security guarantee. Read scan coverage, test results and report limitations.
- The page cannot enable, disable or reconfigure a module. No such control is exposed.
