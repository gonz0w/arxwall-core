# M1 product requirements

Status: Proposed. Owner: Cam. Date: 2026-10-08.
Related: [engineering design](EDD.md), [Test Design](TDD.md).

## Outcome

An operator can authenticate to a deliberately started development instance,
inspect an existing OpenBSD gateway and understand observation freshness without
changing forwarding or native configuration. A CLI and Go/HTMX console expose
the same bounded observation generation. The reference gateway is a disposable
OpenBSD 7.9 AMD64 VM for the initial qualification. On 2026-12-31 Cam
selected OpenBSD 8.0 AMD64 for the next [inventory and aggregate PF
qualification](https://github.com/gonz0w/arxwall-core/issues/43). Keep the
earlier evidence tied to its release. Hardware throughput needs separate
qualification.

| Requirement | Observable behavior | Tests |
|---|---|---|
| M1-001 Native inventory | OS/architecture, interfaces/addresses/counters, routes, PF enabled status/state count/rule counters and base-service health | NATIVE-01, PARSE-01 |
| M1-002 Honest collection | Per-section collection time/status, unsupported/denied/error distinctions, partial/stale and counter-reset handling | FAIL-01, COUNTER-01 |
| M1-003 Read boundary | No native writes; fixed read operations; kernel-authorized helper callers; no native execution in HTTP | PRIV-01, NOCHANGE-01 |
| M1-004 Management security | Loopback-only start, bootstrap credential, bounded sessions, login throttling, CSRF and Host/Origin checks | AUTH-01, HTTP-01 |
| M1-005 Shared contract | CLI, JSON and HTML report the same generation/status; bounded list and error semantics | CONTRACT-01 |
| M1-006 Useful interface | Overview/Networks/Access/Traffic/System read views, actual counter trends, accessible/no-JS operation; future actions clearly unavailable | UI-01 |
| M1-007 Resource control | Single shared collection, coalesced refresh, bounded command output/cache/retention, no process per HTTP request | LIMIT-01, PERF-01 |
| M1-008 Independent forwarding | Management/helper restart/failure neither modifies native config nor interrupts configured forwarding | RESTART-01, NOCHANGE-01 |
| M1-009 Reproducible acceptance | Identified source revisions, native fixtures/receipts and honest compatibility status | BUILD-01 |

## Proposed budgets

Small fixture: 8 interfaces, 64 addresses, 256 routes, 512 rule counters and 60
minutes of interface counter samples. Combined management/helper/console warm RSS
target: at most 128 MiB, excluding OS caches/native daemons. Idle CPU target:
below 1% of one core over five minutes. Cached page target: p95 under 250 ms for
10 authenticated readers on recorded AMD64 hardware. These are acceptance goals,
not benchmark results or arbitrary supported-network limits.

Collection interval defaults to 10 seconds, one collection at a time. A command
has a 3-second deadline and at most 4 MiB output; a generation has a 15-second
deadline. Retain at most 360 counter samples per interface and 256 selected rule
counter series; aggregate omitted series and report truncation. Inventory limits
are configured, bounded and visible. Lists default to 100 and cap at 500 rows.

M1 excludes raw packet capture, unrestricted live state dumps, privileged mutation,
DNS query capture, VPN secret/config dumps, public HTTPS management and all IDS/IPS.
No-zero/absence semantics and partial results matter more than decorative charts.
