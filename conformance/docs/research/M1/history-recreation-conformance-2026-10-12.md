# Native zero counters and interface recreation

Date: 2026-10-12 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-history-recreation.md),
[Conformance #61](https://github.com/gonz0w/arxwall-conformance/issues/61),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[sanitized receipt](history-recreation-conformance-2026-10-12.json).
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01, BUILD-01.

## Result and executed candidates

An original fixed test-only root controller created unaddressed lo1 in the owned
OpenBSD guest, destroyed it, recreated it and removed it again. No address,
interface-up or traffic operation was added. Before each transition the same
explicitly owned Core was observed idle, then stopped with expected UID/GID and
without collector children. The mutation preceded the lower unprivileged original
getifaddrs read; Core resumed inside the independent bracket. Each exact next
publication was pinned explicitly. Complete counter source sets and selected
intervals/totals matched the lower/upper native reads with native index/MTU.

Before creation, selected lo1 history returned interface-not-observed 404. The
first actual creation point was exactly predecessor + one, with a single sample,
baseline continuity, genuine string-zero native totals and null delta. Independent
kernel reads agreed with its public index/MTU. Subsequent adjacent points retained
the entire prefix, unchanged identity and zero totals, with exact elapsed
nanoseconds and zero continuous deltas.

The exact first disappearance publication had fresh ready interface/counter
sources with lo1 absent from the native and public sets. History remained 200
for the observed selector, with interface-missing continuity and explicit null
identity/totals/delta. Repeated absence preserved every earlier sample, did not
invent zero, and kept the pre-creation selected history at 404. Recreation's exact
first point was a new baseline/null delta with real zero totals; subsequent
continuous zero rates did not bridge the observed absence. The checker accepts
index reuse or a changed index and makes no object-lifetime assertion.

Every appended source pair and selected public source/view was checked. Actual
CLI and compiled Console full/HTMX fragment tables, source links and SVG agreed
with pinned API history. Earlier created, absent and recreated windows remained
immutable apart from permitted read-time freshness aging. Intermediate periodic
points received public source/view checks; native brackets cover selected points.
Both checker and outer driver performed fixed cleanup. Native lo1 and ownership
marker were absent, and complete native interface and lo0 configuration hashes
matched their original values.

| Executed repository | Revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `5a8a4f34183ae49dcb85524243014b4feee444b1` | SSH signature and DCO verified |

All candidates were committed, clean and frozen before execution. All
260 selected source files (Core 134, Console 38,
Conformance 88) matched their executed blobs before and after
the run. The evidence-only follow-up preserves this executed source closure.

OpenBSD 7.9 AMD64 ran under
QEMU emulator version 11.1.1 TCG on Darwin ARM64 with 4 CPUs and
4096 MiB. Pinned Go 1.27.1 built Core/CLI natively with CGo.
Checksum-verified pure-Go Console/checker/components cross-builds actually ran on
the target kernel. Core startup suites were compiled only; native fuzz executed
seed corpora. Host race/fuzz remained separate gates.

## Mandatory outcomes

All 91 component Test/Fuzz seed groups,
19 ordinary checks,
7 aggregate PF checks and 22 history
checks passed. Ordinary composition independently checked 4
counter rows and 8 IPv4 / 14
IPv6 routes. Exact required names and receipts, native/source/executable hashes,
configuration hash equality and qualification flags are retained in the JSON.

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
- `history-native-created-interface-first-zero-baseline`: passed.
- `history-native-disappearance-exact-first-missing-gap`: passed.
- `history-native-repeated-absence-null-facts-and-pinned-views`: passed.
- `history-native-recreation-baseline-and-continuous-zero-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

The wider suite reran initial/retained counter denial, actual timeout, real native
prefix plus synthetic malformed suffix, same-Core recovery, observed 35-second
pause/timing gap, retained inventory identity denial, native MTU change/restoration
and fresh-context startup without identity. Historical eighteen-check evidence
retains its original scope and cannot qualify this twenty-two-check profile.

## Authority, preservation and cleanup

Products and original kernel oracle ran as UID/GID 32767 without supplementary
groups. The original native base C controller admitted only real/effective root,
OpenBSD 7.9 AMD64 and exact preflight/create/destroy/cleanup actions for fixed lo1.
Preflight required absent interface and absent marker. Creation recorded its
native index in a root-owned mode-0600 regular, single-link, no-follow marker;
destruction required matching ownership. Native probes refused wrong-user,
unknown/extra arguments, destruction without ownership, repeated creation,
preflight with existing interface, substituted zero ownership and unsafe marker
permissions. Successful fixed cleanup restored the preflight configuration.
Source checksum was verified before native static cc compilation with warnings as
errors. Controller image hashes and copied tools/libraries stayed unchanged.

This intentionally mutated the disposable interface during the test interval;
restoration was verified afterward. No physical interface, assigned address,
interface-up action, route, PF rule, forwarding switch, service or clock was
written by this new fixture. No product mutation authority, arbitrary native
selector, runtime dependency, persistent service or live lab change was added.
Complete before/after native ifconfig -A and lo0 configuration hashes matched,
and all five existing configuration/PF/forwarding/route-topology/service-name
preservation comparisons passed. Mutable route use/reference counters can change;
route topology remained unchanged.

Both owned Core/Console compositions stopped/reaped and released listeners. Fresh
state and prior jail credential were removed. Copied ifconfig/netstat permissions
returned to 0555, fixture mode returned to native, and all original/copy executable,
library and resolver/hosts/services hashes matched. All mandatory authority,
preflight, restoration, preservation, bootstrap refusal, VM teardown, immutable
baseline and source-input gates passed. Export contains only fixed names/counts/
hashes/flags/receipts; no raw inventory/totals/process rows, credentials or host
paths are published.

Host `make check lint test secrets go-check go-race go-fuzz` passed, including
58 Python tests and seven bounded fuzz targets. Five recreation behavioral test groups
reject skipped first creation/disappearance/recreation, changed prefixes,
null-as-zero, invented missing/identity/delta facts, substituted native zero/index/
MTU sources, present public rows for absence, borrowed counter intervals and
incorrect intermediate continuous source pairs. Reused and changed index recovery
vectors both require baseline. Wider receipt regressions reject missing checks,
old/retagged partial seven/nine/twelve/fifteen/eighteen-check receipts and invalid,
missing or unequal interface/loopback configuration hashes or mandatory flags.

## Attempts

- Attempt 1, `8c1f602187f7f846441da6a0b3bf313496614b70`: failed at `history-native-recovery-baseline-then-continuous-without-gap-bridge`; retained at its actual candidate.
- Attempt 2, `5a8a4f34183ae49dcb85524243014b4feee444b1`: all scoped qualification gates passed.

The first candidate failed at the existing counter-recovery assertion before
recreation runtime execution. All 90 component groups, ordinary/PF checks and
restoration/preservation/VM/base/source gates passed. Source review identified a
race: restoring the copied read permission before a fresh read could let that read
drain the periodic recovery baseline and select a later continuous point. The
signed follow-up uses the explicitly owned idle/childless Core pause, restores
only the fixed copied counter seam inside the native bracket and selects exactly
the first recovery publication. An additional behavioral regression rejects
skipped baselines, altered prefixes, invented slopes and missing source/identity
facts. Both initial and retained counter recoveries use this path; native interval
and exact-publication guards stay strict.

## Remaining acceptance

Observed native interface absence/recreation and genuine zero history for fixed
lo1 are qualified. Counter decreases/reset with nonzero traffic, other identity
clues, backward/overlapping clock cases, physical NICs, external wire metering,
atomic reads/interface lifetime, forwarding under these fixtures, browser and
accessibility behavior, sustained resources/hardware throughput and full M1 remain
separate. Parent #15's second criterion remains unchecked.
