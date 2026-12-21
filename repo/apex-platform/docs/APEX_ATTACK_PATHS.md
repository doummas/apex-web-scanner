# APEX attack paths

## Status: NOT IMPLEMENTED

No attack-path engine exists in the current tree. This document records the gap honestly; there is no placeholder module claiming this capability.

## What APEX has today

- **Finding graph** (`apex/core/graph.py`): relationships between findings where one finding's evidence or location supports another (shared endpoints, parameters, hosts). Covered by existing tests.
- **Application map / RTIG** (`apex/appmap.py`): pages, forms, endpoints, resources, controls, hypotheses with evidence references. Hypotheses describe candidate issues inferred from observed structure (e.g., input reflected in a page, form with state-changing action, missing auth hints). They are labelled assumptions/hypotheses, not confirmed exploit chains.
- **Workflow / analysis surfaces** (`apex/intel`, `apex/vpi`, `apex/scanascode`, reporting): deterministic rule evaluation and reporting over findings; no multi-step exploitation or state machine.

## What is missing for APEX 2.0 attack paths

- A chain model that composes findings into ordered steps with preconditions, effects and evidence for each edge (e.g., reflected XSS + missing CSP + session cookie without HttpOnly; open redirect + OAuth redirect_uri).
- Path ranking with explicit confidence and validation status; paths must inherit the weakest evidence state of their links and never exceed confirmed/POTENTIAL labels.
- Interactive validation that is scope- and budget-safe; no automatic exploitation is implemented or permitted.
- Reporting integration: diagrams/sequence views and per-edge evidence; current RTIG can be rendered as a graph in the UI but is not an attack-path plan.

## Constraints for any future implementation

- Do not claim exploitability from unconfirmed links.
- Every validation request must pass through `ScopedClient` with scope re-check and budget; no new network path.
- Write/state-changing chain steps require explicit active-write authorisation and rollback design, which does not exist yet.
- Chain generation must be deterministic and testable against lab fixtures with known ground truth.

## Test coverage

None for attack paths (not implemented). Existing tests cover finding graph links (`tests/test_graph.py`, `tests/test_risk.py`) and application-map evidence integrity (`tests/test_appmap.py`, `tests/test_rtig.py`).
