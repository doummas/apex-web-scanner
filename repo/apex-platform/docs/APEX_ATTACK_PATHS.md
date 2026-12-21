# APEX attack paths

## Status: Implemented (partial)

A deterministic attack-path composition engine exists in `apex/paths/engine.py`. It
joins recorded findings that already describe individual weaknesses into a small,
ranked set of ordered chains. It sends no requests and cannot validate a chain.

## What was built

- Declarative chain templates (`TEMPLATES`) that combine existing finding rules,
  for example reflected input + weak CSP + weak session cookie (session theft),
  open redirect + OAuth/OIDC configuration, injection signal + exposed data,
  SSRF confirmation + exposed service, published API description + object
  authorization failure, and a WordPress source handler plus a live write route.
- Only CONFIRMED and POTENTIAL findings may be chain links. Informational
  observations, research candidates and rejected findings are excluded.
- A path inherits the weakest link state: one POTENTIAL link keeps the whole
  path POTENTIAL. A path is never above its weakest link.
- Paths are deterministic: same findings give the same path ids and order.
  Paths carry preconditions, effects, edge evidence (finding ids, evidence
  ids) and an explicit claim that exploitation was not attempted.
- A module `attack_paths` runs after `appmap` in the web, wordpress, full,
  active, quick, standard, deep and comprehensive profiles. It stores the result
  in `ctx.shared["attack_paths"]` and persists it as light scan state.
- Test `PATH-CHAIN-001` is registered as PASSIVE and marks executed when
  eligible findings exist (with the number of composed paths) and
  not_applicable when there are no eligible findings.

## What stays partial

- The engine composes observations; it does not exercise steps, send
  validation requests, or build an interactive validation flow.
- The WordPress template links source analysis to a live route without proving
  they are the same deployment (recorded as a limitation on the path).
- Reporting renderers (diagrams, sequence views) do not show attack paths yet.
- Business-logic state machine, browser exploration, egress proxy and HTTP/2
  remain unimplemented.

## Constraints kept

- No new network path: the engine reads findings and evidence only.
- No claim of exploitability: every path says exploitation was not attempted.
- Chain generation is deterministic and testable against known fixture inputs.

## Test coverage

`tests/test_attack_paths.py` covers: empty input, same-host chaining, weakest
state inheritance (POTENTIAL wins over CONFIRMED), all-confirmed paths, host
separation, exclusion of informational/research/rejected findings, determinism,
context store integration, module marking, profile wiring, and persistence of
`attack_paths` in scan state.
