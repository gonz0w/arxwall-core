# Shared observation cache Test Design

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [requirements](PRD.md), [engineering](EDD.md),
[decision](../../adr/0007-observation-cache.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-002 / FAIL-01 | Initial denied read, partial timeout after success, success with empty table, aged and future-clock projection | Missing stays absent; old facts stale with original fact times and latest failure; valid sections ready; no fabricated zero |
| M1-007 / LIMIT-01 | 200 concurrent refresh requests during a blocked collection, explicit refresh, periodic tick, cached reads during collection | Exactly one active collector; flood coalesces without follow-up; reads retain exact generation and return collecting health |
| M1-007 / LIMIT-01 | Oversized interfaces/addresses/counters/routes/strings; invalid status/times/table/facts | Explicit limit-exceeded or malformed status before retained allocations; no invalid new facts |
| M1-005 / CONTRACT-01 | Mutate source and reader slices, nested addresses and optional scalar pointers; simultaneous publications/readers | Cached facts unchanged; race test passes; successful empty list remains explicit |
| M1-005 / CONTRACT-01 | Exact generation lookup after new publications and after ninth publication | Stable facts while retained; explicit expired error after eviction; no mixed generation |
| M1-008 / RESTART-01 | New cache, canceled collection, attempted scheduler reuse, source ignoring cancellation | New context/pending state; old IDs expired; stale prior facts; single-use owner waits for worker and never overlaps replacements |
| M1-007 / FAIL-01 | Parent deadline after early section success but before late success | Early section retained; late facts timeout/missing |
| M1-007 / LIMIT-01 | Reach the earlier parent deadline before the first health check while its timer is pending | Skip the clock report and inventory, record timeouts for configured sources and leave unconfigured PF sources not-collected |
| M1-007 / LIMIT-01 | Start one nanosecond past the parent deadline without clock, PF or rules sources | Inventory and endpoint reads time out. Unconfigured clock, PF and rules sections remain not-collected. |
| M1-007 / LIMIT-01 | Advance the scheduler clock to the generation deadline after a successful clock report, before the context timer fires | Preserve the report, skip later inventory, endpoint and PF reads, and record timeout for skipped work |
| M1-009 / BUILD-01 | Local CGo/pure-Go/race and cross-build; unprivileged synthetic suite in disposable 7.9 AMD64 | Exact candidate/binary/source hashes and required suite pass, VM disposal/baseline receipts |

Synthetic source functions are private test seams; callers cannot choose native
commands, paths or profiles. Public contract/authentication, PF composition,
counter gaps/rates/history, native collector integration, hard shutdown bounds,
forwarding and performance qualification remain open. The native fixture uses
synthetic observations only; it neither executes ordinary collectors nor changes
interface/route/PF configuration. A failed native suite prevents a success receipt.
