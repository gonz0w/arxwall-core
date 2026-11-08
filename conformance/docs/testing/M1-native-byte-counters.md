# Independent native raw byte counters

Scope: [Conformance #49](https://github.com/gonz0w/arxwall-conformance/issues/49),
child of [#15](https://github.com/gonz0w/arxwall-conformance/issues/15).
Trace: M1-001/002/003/005/009; NATIVE-01, PARSE-01, CONTRACT-01, NOCHANGE-01,
BUILD-01. Core's M1 packet, inventory Test Design and management v1 contract own
product semantics; [ordinary composition](M1-read-composition.md) owns the
surrounding authentication/history/PF checks.

Run `make native-read` from clean committed sibling candidates. The original
Conformance base-C probe compiles with the guest's fixed `/usr/bin/cc` before
baseline snapshots. Its transferred source, executable, compiler, base libc,
netstat and interface/socket headers are fingerprinted. It accepts no arguments
and refuses root. The ordinary checker invokes only the fixed guest path
`/home/arxwall-conformance/counter-oracle`, unprivileged, with clean environment,
bounded output and owned deadline/process-group cleanup. The driver separately
requires no-output root and unexpected-argument refusals.

[OpenBSD getifaddrs(3)](https://man.openbsd.org/getifaddrs.3) documents AF_LINK
`ifa_data` as `struct if_data`. The probe reads each link record once, including
index, MTU and exact uint64 input/output byte totals. IP address aliases never
multiply counters. It validates the complete source before emitting a versioned
tab-delimited frame with exact final row count. Missing link data, unsafe/long
names, zero index, duplicate names/indexes and more than 4096 sources fail.
No raw inventory is included in public evidence. This is independent of Core's
netstat utility/parser, with no copied product source or imports; it observes the
same kernel, not an external hardware/wire meter.

The independent decoder requires exact header/trailer, final newline, five fields
per row, canonical unsigned integers, unique names/indexes and complete bounded
counts. Bounds: 2 MiB, 128-byte row, 15-byte name, uint16 positive index, uint32
MTU including observed zero, uint64 totals, 1–4096 rows. Malformation, truncation
and overflow acquire no prefix facts. Genuine zero totals and exact high values
remain valid. Observed zero MTU is valid for native virtual interfaces; absent/null
MTU is not inferred as zero.

The mandatory `independent-native-counter-api-cli-console-and-pages` check takes
an independent before reading, requests a fresh completed generation, then walks
every limit-one raw-counter page. Its section must match the summary. Every CLI
cursor, authenticated full page, workspace fragment and pinned API replay must
retain exact metadata, totals and page boundaries. Full/fragment HTML compares
five cells in each specific row, including the generation-bound history link.
Missing/extra/swapped/substituted rows or values found in another row fail.
Only view time and currently collecting may change between API/CLI replays.

An independent after reading must have exactly the same source names, indexes
and MTUs. Every public source occurs exactly once, its MTU is exact and its totals
fall inclusively between monotonic before/after kernel readings. The successful
counter collection interval must fall after the completed before read and before
the after read starts; successful and attempt timestamps must agree with a ready
latest result. No reset/churn retry is hidden. Stable observed identity clues do
not establish lifetime, and the bracket is not an atomic cross-interface snapshot.

Regressions mutate every public field and successful timestamp, exact bounds,
framing, source identity/sets, zero/high totals, page metadata and HTML rows/links.
The seventh bounded host fuzz target exercises the frame/public row validators;
native components execute its seed corpus. High totals, zeros and reset/recreation
clues are synthetic tests, not induced native reset or high-volume qualification.
The driver requires a positive bounded integer counter-row receipt, exact check
list, all ordinary/PF/component checks, authority refusals, unchanged snapshots,
bootstrap refusal and owned VM/base/source cleanup. Evidence-only follow-ups
preserve frozen executed source; failed attempts remain candidate-bound.

Induced native history reset/recreation/identity/timing/failure/partial cases,
full UI freshness/missing semantics and actual browser accessibility, helper
stress, hardware/performance, all-network support and full M1 remain separate.
This adds no product runtime dependency, product mutation, persistent service or
live lab change. Parent #15 remains open.
