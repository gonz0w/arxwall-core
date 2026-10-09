# Management boundary Test Design

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [PRD](PRD.md), [EDD](EDD.md),
[contract](../../contracts/management-v1.md), [ADR 0008](../../adr/0008-management-boundary.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-004 / AUTH-01 | Missing, wrong, duplicate and cookie-only credentials; auth flood, valid client after flood | Fixed denial without cache read/secret reflection; bounded failure state; valid authority remains usable |
| M1-004 / HTTP-01 | Host/port/proxy, browser Origin/Fetch headers, request bodies, encoded paths, duplicate/unknown query, wrong method | Denial before data access; no CORS/cookie; exact methods; no reflected input |
| M1-004 / AUTH-01 | Exclusive bootstrap, private load, public file/directory, symlink, hard link, malformed contents, FIFO, credential replacement | Owner-only canonical credential; unsafe files refused without blocking; new verifier rejects old token |
| M1-003 / PRIV-01 | Required disposable root probe | Public server constructor refuses root before opening management service |
| M1-005 / CONTRACT-01 | JSON decoded without DTO assumptions, paging and cursor resource/limit changes, expired generation | Same selected generation, canonical bounded pages and explicit 410; no fallback to current |
| M1-002 / FAIL-01 | Missing vs empty, stale timeout with old timestamps, partial family routes, pending and PF integration absent | Null vs empty preserved; original fact times; partial flag; explicit pending/not_implemented |
| M1-005 / CONTRACT-01 | Max uint64 counters/route totals, hostile name, nullable MTU/lock | Decimal strings retain all bits; JSON escapes names; unknown values stay null |
| M1-007 / LIMIT-01 | Handler saturation, concurrent readers, refresh flood, connection close races and throttle clock | Fixed caps, no extra cache access for refusal, no slot leak, bounded refresh; host race test passes |
| M1-004 / HTTP-01 | Real IPv4/IPv6 loopback clients through the public constructor and pending cache, forbidden bind profiles, oversized header, cancellation | Both loopback families accepted; valid client served; header rejected; listener and shutdown watcher close |
| M1-009 / BUILD-01 | Foundation/CGo/pure-Go/race/fuzz/cross-build, native unprivileged suite and separate root refusal | Required tests pass with exact source/binary/kernel and disposable teardown/baseline receipts |

Selector fuzzing covers canonical IDs, query/cursor decoding and numeric bounds.
Contract examples are synthetic and checked against actual emitted JSON. Native
tests generate temporary credentials within the guest and remove them; no token
or private inventory is copied to the repository or response. The root-specific
test skips in the nobody suite and must separately pass as root.

Console browser login/sessions/CSRF, CLI/Console consumers, independent black-box
Conformance, native collector/PF composition, product executable/startup/confinement,
traffic/restart and measured performance remain separate acceptance work.
