# History management Test Design

Status: Proposed implementation candidate. Date: 2026-10-09.
Related: [PRD](PRD.md), [EDD](EDD.md),
[contract](../../contracts/history-v1.md),
[ADR 0012](../../adr/0012-history-management.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-002 / COUNTER-01 | Full uint64 totals/deltas, exact nanoseconds, zero, baseline and null gaps | Decimal string precision; no fabricated rates |
| M1-002 / FAIL-01 | Failed counters with retained inventory, reset/identity/timing gaps and uncertain identity | Point statuses/reasons distinct from inventory metadata |
| M1-004 / AUTH-01, HTTP-01 | Missing authority, hostile Host/browser headers and POST history | Denied before cache access; no native execution or reflection |
| M1-005 / CONTRACT-01 | Exact ID, pending, expiry, unknown name and private failure | Distinct fixed 503/410/404; no fallback or private diagnostics |
| M1-007 / LIMIT-01 | 360 points, oversized name/query, invalid UTF-8/control, duplicate/unknown/page selectors | Bounded response; invalid selections refused before cache/network access |
| M1-005 / CONTRACT-01 | Client/CLI fixed path, exact name/ID and original JSON/errors | One request; strings/nulls unchanged; invalid selectors do not reach server |
| M1-009 / BUILD-01 | Public vectors, host normal/pure-Go/race/cross-build and selector fuzz | Stable documented examples and gates pass |
| M1-001, M1-005 / NATIVE-01, CONTRACT-01 | CGo Core history vs raw counter/interface pages at two real generations; independent arithmetic/timing; compiled CLI | Exact source facts/intervals/delta; CLI agreement |
| M1-005 / CONTRACT-01 | Pinned reads before/after newer publication | Same samples, no added collection or later samples |
| M1-008 / RESTART-01 | Signal stop/listener release/restart with old history ID | New context, explicit 410, owned cleanup |
| M1-009 / BUILD-01 | Missing/skipped tests, partial zero-exit probe, source/isolation/teardown failure | No qualification success |

Do not mutate native interfaces/counters to induce synthetic reset vectors.
Actual collector/history composition is qualified separately from synthetic
API fixtures. Console charts/accessibility, full forwarding and resource targets
remain open; no live appliance or persistent product service is used.
