# Counter history cache Test Design

Status: Proposed implementation candidate. Date: 2026-10-09.
Related: [requirements](PRD.md), [engineering](EDD.md),
[decision](../../adr/0011-counter-history-cache.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-002 / COUNTER-01 | Full uint64 subtraction, nanosecond separation and unchanged totals | Exact deltas; genuine zero retained; first point has no delta |
| M1-002 / FAIL-01 | Each failed native counter status with attached and retained facts; recovery | No new totals or delta on failure; explicit gap; recovery establishes baseline |
| M1-002 / COUNTER-01 | Either counter decreases; index/domain/MTU/flags change; absent identity, MTU mismatch, disappearing/reappearing interface | Raw valid totals retained; no slope across reset, uncertainty or observed identity change |
| M1-002 / COUNTER-01 | Different generation/interface/counter intervals, overlap, zero/backward time and >30-second interval | Counter completion separation only; uncertain timing breaks line |
| M1-005 / CONTRACT-01 | Read pinned history while publishing seven newer generations; all eight windows at 128 interfaces | Samples stable, no later points; next publication expires oldest ID without fallback |
| M1-007 / LIMIT-01 | 360-point view, 367-frame journal, inclusive one-hour clipping, >367 changing names | Bounds maintained; no unbounded name registry; first/excluded-predecessor deltas absent |
| M1-002 / FAIL-01 | Duplicate/invalid names and disjoint union exceeding 128 | Affected history section rejected or whole frame limit-exceeded; no fabricated rate |
| M1-005 / CONTRACT-01 | Mutate source, returned identity/totals/delta and observation; concurrent reads/publication | No mutable cache aliases; host race suite passes |
| M1-008 / RESTART-01 | New cache, old ID, initial failure and never-observed selector | Pending/expired/absence remain distinct; no inherited history or invented interface |
| M1-007 / LIMIT-01 | Focused arithmetic/timing fuzzing across uint64 and signed duration extremes | Delta exists only for eligible samples; exact arithmetic and positive bounded duration |
| M1-009 / BUILD-01 | Missing/skipped required native tests, zero exit without final PASS, changed source, isolation/teardown failure | No qualification success; complete product dependency closure recorded |
| M1-009 / BUILD-01 | Full host/pure-Go/race/cross-build gates; complete synthetic cache suite as nobody on OpenBSD 7.9 AMD64 | Identified clean signed candidate, required native tests, unchanged baseline and destroyed VM |

The scoped native test uses synthetic observations and a pure-Go cross-built
executable running on the actual target kernel. It does not execute the native
inventory collector or PF helper. Public history schemas, CLI/Console charts,
actual collector/history composition, observed hardware throughput, total RSS,
clock accuracy and full forwarding/M1 acceptance need subsequent qualification.
