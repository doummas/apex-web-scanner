# Edge-case research (Module 25 subset, APEX 0.9.0)

Module 25 is implemented as a native APEX scanning module, not as a separate
application. It runs through the existing scope enforcement, scoped HTTP client,
findings database, evidence sealing, verification gate and reporting engine.

## Honest coverage statement

Five active probes are implemented and validated against an isolated loopback
laboratory with synthetic data. The remaining areas of the specification are not
implemented and are not claimed as covered. In particular, APEX does not claim
complete coverage of unknown vulnerabilities.

| Area | Rule | Status | Property tested |
|---|---|---|---|
| 25.1 state machine | `EDGE-STATE-001` | Implemented | A single-use coupon must transition from unused to redeemed exactly once. |
| 25.2 temporal/concurrency | `EDGE-RACE-001` | Implemented | Concurrent withdrawals must not exceed the synthetic starting balance. |
| 25.4 cache/state | `EDGE-CACHE-001` | Implemented as anomaly only | A cached response must not be served for a different tenant key. |
| 25.6 parser/protocol | `EDGE-PARSE-001` | Implemented | A query parameter must not change the role derived from an authenticated identity. |
| 25.11 fail-open/error paths | `EDGE-AUTHZ-001` | Implemented | An invalid credential must not reach a protected function. |
| 25.3, 25.5, 25.7-25.10, 25.12-25.20 | — | Not implemented | No probe, corpus, metamorphic engine or dedicated report section is claimed. |

## Safety controls

- Probes run only when the scan mode is `LAB_ONLY` and the target host is a
  loopback address. Otherwise the module records a skip and sends no request.
- The laboratory server binds to `127.0.0.1`, stores state in memory and uses
  synthetic identifiers only.
- No exploitation, persistence, credential attack, data extraction, denial of
  service or external network request is performed.
- The concurrency probe uses four bounded requests and a synthetic balance.
- The cache probe requests synthetic banner values only. It does not read another
  user's private data.

## Anomaly versus vulnerability

`EDGE-CACHE-001` is deliberately recorded as `INFORMATIONAL` with the tag
`not-a-vulnerability`. A stale response is a correctness observation, and no
security impact is asserted without independent evidence. The other four rules
record a documented property violation demonstrated by repeatable active
responses. Their limitations state that the impact was demonstrated on synthetic
laboratory state only.

## Profiles and commands

```bash
# Starts the isolated synthetic laboratory, then scans it.
apex lab serve --kind edge-vuln --port 9010
apex scan http://127.0.0.1:9010 --profile edge --allow-cidr 127.0.0.0/8 \
  --mode LAB_ONLY --authorized-by "me" --reference "local lab" --i-am-authorized
```

The `edge` profile selects only the laboratory probe module. It is not part of
the `full` profile because active probes must never be pointed at a production
target by accident.

## Results are not general claims

The regression laboratory proves the probes distinguish a deliberately broken
implementation from a clean one. It does not establish real-world precision,
recall or coverage. A passing clean laboratory is not evidence that an arbitrary
application enforces the same property.
