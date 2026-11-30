# Native history MTU identity transitions

Date: 2026-10-12 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-history-mtu.md),
[Conformance #59](https://github.com/gonz0w/arxwall-conformance/issues/59),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[sanitized receipt](history-mtu-conformance-2026-10-12.json).
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01 and BUILD-01.

## Result and candidates

The fixed root fixture changed actual disposable guest lo0 MTU from 32768 to
16384 and restored 32768. Before each mutation, the explicitly owned same Core
was observed idle, stopped with its expected UID/GID and without collector
children. The native transition preceded the lower independent getifaddrs read;
Core resumed only inside the bracket. Both exact next publications were selected
explicitly, with ready native counters and interface identity. Every complete
counter source set and selected counter interval/totals matched its native lower/
upper bracket. Independent kernel reads verified selected lo0 index and MTU;
other public identity clues stayed unchanged.

Both transition points preserved the entire older history prefix and exact
adjacent generation, with nondecreasing real totals, identity-changed continuity
and explicit null delta. Counter intervals remained nonoverlapping and within
30 seconds, excluding reset/delayed-sampling ambiguity. Each subsequent selected
publication received another native counter bracket. Every appended adjacent
same-identity pair had exact source differences and elapsed nanoseconds; rates
started from the new baseline and never bridged the MTU change. Intermediate
periodic points had public source/view checks, not individual native brackets.

Pinned API and actual CLI interface/counter/history sources agreed with compiled
Console full/fragment history tables, source links and SVG segments. Original,
changed and restored histories remained immutable apart from permitted read-time
freshness aging. The complete native loopback configuration hash matched before/
after. Fixed restoration ran in the checker and again in the host-driven fixture
cleanup; copied-tool restoration and all owned process/state cleanup passed.

| Executed repository | Exact revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `c2fdc69dd3ea1738b5bf11f4ab3d8861ab17b266` | SSH signature and DCO verified |

All candidates were committed, clean and frozen before execution. All
255 selected source files (Core 134, Console 38,
Conformance 83) matched their executed blobs before and after the
run. The evidence-only follow-up preserves the executed source closure.

OpenBSD 7.9 AMD64 ran under QEMU
11.1.1 TCG on Darwin ARM64 with
4 CPUs and 4096 MiB. Pinned Go 1.27.1 built
Core/CLI natively with CGo. Checksum-verified pure-Go Console/checker/components
cross-builds actually ran on the target kernel. Core startup suites were compiled
only; native fuzz executed seed corpora. Host race/fuzz remain separate gates.

## Mandatory outcomes

All 85 component Test/Fuzz seed groups,
19 ordinary checks,
7 aggregate PF checks and 18 history
checks passed. Ordinary composition independently checked 4
counter sources and 8 IPv4 / 14
IPv6 routes. Required names, executable/native/source hashes and exact receipts
are retained in the JSON.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-owned-core-pause-native-timing-gap-and-pinned-views`: passed.
- `history-timing-recovery-continuous-deltas-without-gap-bridge`: passed.
- `history-identity-denied-native-counters-retained-inventory-no-slope`: passed.
- `history-identity-repeated-denial-preserves-null-clues-and-pinned-views`: passed.
- `history-identity-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-native-mtu-change-exact-first-identity-gap`: passed.
- `history-native-changed-mtu-continuous-deltas-and-pinned-views`: passed.
- `history-native-mtu-restoration-gap-and-continuous-resumption`: passed.
- `history-initial-identity-denial-first-native-counter-publication`: passed.
- `history-initial-identity-repeated-denial-no-inherited-inventory`: passed.
- `history-initial-identity-first-recovery-baseline-and-continuous`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

The wider suite reran initial/retained counter denial, actual timeout, real native
prefix plus synthetic malformed suffix, same-Core recovery, observed 35-second
pause/timing gap, retained inventory identity denial and fresh-context startup
without identity. Historical fifteen-check evidence retains its earlier scope;
it cannot qualify this eighteen-check profile.

## Preservation, authority and cleanup

Core, CLI, Console and kernel oracles used UID/GID 32767 without supplementary
groups. A fixed test-only native C controller alone wrote the owned guest's lo0
MTU. It admitted only the initial 32768 profile and fixed change/restore actions,
required real/effective root and exact OpenBSD 7.9 AMD64, and rejected wrong-user,
unknown and extra-argument invocations. The native source was checksum-verified
before base-cc static compilation with warnings as errors; the image hash stayed
unchanged. Preflight itself only read the initial profile.

No product mutation authority, arbitrary interface/value/path/action selector,
new runtime dependency, persistent service or live lab change was introduced.
The intentionally changed interval is a fixture mutation; preservation requires
restoration afterward, rather than claiming uninterrupted native configuration.
No guest address, PF rule, forwarding switch, service or clock was written. All
five existing configuration/PF/forwarding/route-topology/service-name comparisons
and the extra complete native loopback restoration passed. Mutable route use/
reference counters can change; topology comparison remained unchanged.

Both owned Core/Console compositions stopped/reaped and released their listeners.
The fresh state directory and prior jail credential were removed. Copied ifconfig
and netstat permissions returned to 0555, fixture mode returned to native, and all
original/copy executable/library/resolver/hosts/services hashes stayed unchanged.
All authority/preflight/bootstrap refusals, preservation/restoration, VM teardown,
immutable baseline and source-input gates passed. Public evidence exports fixed
receipts/counts/hashes, without raw inventory, totals, process rows, credentials
or host paths.

Host `make check lint test secrets go-check go-race go-fuzz` passed, including
58 Python tests and seven bounded fuzz targets. Six new behavioral component
tests reject skipped first transitions, changed prefixes, borrowed/unchanged MTU,
other changed clues, omitted nullable fields, invented rates, resets/decreases,
ambiguous timing, wrong intermediate deltas and missing/duplicate/substituted
native index/MTU sources. A deterministic HTTP regression waits for an in-flight
periodic collection to settle, anchors refresh to the completed current point and
refuses that existing point while the accepted refresh is still queued. Native
interval guards remain strict; exact transition/startup selectors are unchanged.
Genuine zero is a synthetic vector; native traffic
comes from actual guest observations. Receipt tests reject every missing check,
old seven/nine/twelve/fifteen-check receipts, retagged incomplete receipts and
missing/unequal/invalid loopback restoration hashes or authority flags.

## Attempts

- Attempt 1, `32e9f07ec86df9b452a02a7f915740c6de23ce02`: failed at `history-identity-denied-native-counters-retained-inventory-no-slope/native-counter-interval`; retained at its actual candidate.
- Attempt 2, `c2fdc69dd3ea1738b5bf11f4ab3d8861ab17b266`: all scoped qualification gates passed.

The first candidate failed before executing the MTU fixture: a periodic counter
publication was selected using an older caller generation and preceded the
independent lower native bracket. All 84 component groups, ordinary/PF checks,
restoration/preservation/VM/base/source gates passed, but history qualification
failed honestly. The follow-up drains already-running collection after the lower
read and anchors a fresh request to its completed current generation, with the
HTTP regression above. It does not relax interval guards or skip exact startup/
transition/recovery points.

## Remaining acceptance

This qualifies an observed MTU clue change and restoration for selected lo0.
Native counter reset, interface recreation/index/domain/flag changes, backward/
overlapping clock changes, physical NICs, high-volume zero history, external wire
metering, atomic snapshots/interface lifetime, forwarding under these fixtures,
browser/accessibility, sustained resources, hardware throughput and full M1
remain separate. Parent #15's second criterion remains unchecked.
