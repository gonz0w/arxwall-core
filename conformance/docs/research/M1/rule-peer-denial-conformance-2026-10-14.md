# Rule-listener peer credential denial evidence

Date: 2026-10-14, America/Denver. Result: scoped native pass.
[Machine receipt](rule-peer-denial-conformance-2026-10-14.json),
[Test Design](../../testing/M1-rule-peer-denials.md),
[Conformance PR #88](https://github.com/gonz0w/arxwall-conformance/pull/88).
Advances Conformance #17 and Core #43; both broad criteria and full M1 remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `9cb27d09159c24e9177de93d9acbe9642e3e7b96` | 168 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `12364daf2818d18bfee6991f0a375048e5dda42a` | 134 |

The first signed candidate `e3f75a2cce13cf3f6f1a489ce4618cfed1eec287` failed at the grouped idle precondition before any
peer denial. Component/read/standalone-worker and fixture preflight/refusal gates,
source/preservation/teardown/base checks passed. The first controller attempted
to bracket an earlier cached read with later counter observations; source review
identified that invalid setup. A signed repair retains the original selection
already qualified by the actual collection bracket and reports setup substages
separately. The first receipt does not isolate the exact failed substep, so no
unsupported product failure cause is inferred. The complete fresh qualification
below passed; the failed candidate remains recorded in the machine receipt.

The second candidate `b1bc96136d7b04e17fdda5cd89bc3a0a2e7d2f80` passed all 96
serial denials and their descriptor/journal/identity gates, then failed at the
mixed cohort. The fixture incorrectly required O_RDONLY for the inherited pipe.
[OpenBSD's pipe implementation](https://github.com/openbsd/src/blob/master/sys/kern/sys_pipe.c)
creates both endpoints with read/write flags. The signed repair requires the
actual root-created FIFO O_RDWR property and adds a native create/type/owner/mode/
write/read/close round-trip preflight before long builds. The trusted fixed probe
reads only the release byte and closes the endpoint. Denial/listener invariants
are unchanged. Source/preservation/teardown/base checks passed on the failed
candidate; both earlier attempts remain recorded separately.

Clean signed candidates and all selected source blobs matched their Git revisions
and current bytes before/after qualification. The signed evidence-only follow-up
changes no selected source. SSH signatures and author DCO are verified. Historical
receipts keep their original candidates and scope.

The owned isolated OpenBSD 7.9 AMD64 guest used QEMU 11.1.1 TCG on ARM64, four
virtual CPUs and 4096 MiB, loopback SSH and no host mounts. Native Core/CLI/worker
Go 1.27.1/CGo and base static C were compiled with the pinned guest toolchain.
Independent checkers and Console were pure-Go cross-builds. Core infrastructure
supplied builds but its assertions were not run or borrowed. Native fuzz executed
seeds only; no hardware or throughput budget follows from this functional run.

## Complete grouped result

All 145 mandatory native Test/Fuzz seed groups, 19 ordinary read checks,
20 public-rule checks and 10 standalone worker checks passed. Host foundation/
lint/secrets, 68 Python regressions, Go/pure-Go, race, eight bounded fuzz targets
and OpenBSD cross-builds passed separately.

Three original fixed native caller profiles proved actual group-based filesystem
access while denying dispatch: wrong UID with allowed primary group, wrong UID
with allowed supplementary group, and allowed UID with wrong primary GID plus
allowed supplementary group. All real/effective/saved IDs and exact supplementary
groups were verified after permanent drop; successful connect and the root peer
were required, not permission-denied substitution. Each profile made 32 real
connections, sent no request/rights and received bounded no-fact/no-rights server
EOF. Exact client descriptor restoration was required after every connection.

The mixed cohort admitted all three verified prepared process acknowledgements
before the fixed release. Every owned process then passed another 32 connections
and clean reaping: 192 total native denials. This proves overlapping prepared
process lifetimes, not simultaneous residency of every short-lived socket,
fairness, flood behavior or sustained throughput. Bad/withheld readiness, invalid/
incomplete results, contradictions and descriptor replacements have independent
portable regressions; these substitutes are not native expected-fact oracles.

Only the explicitly owned Core handle was paused. Native identity/stopped state
and direct-child observations corroborated both transitions; no HTTP request ran
while stopped. Before/after every profile and cohort, the same live owned listener
retained exact slots 0–4 and private native fstat properties. Its empty root-only
journal and group-access socket retained inode, type, authority, mode and size.
Observed listener childlessness and absence of reserved real/effective peer and
worker IDs passed. Counts alone could not hide displaced/replaced descriptors.
Raw rows/PIDs/inodes/PCB values remain excluded; snapshot absence does not prove
exhaustive continuous child, syscall or capability containment.

After resume, the same selected API, actual CLI, full/fragment Console and all
limit-one pages retained exact immutable native facts and attempt metadata, with
honest read-time freshness. Fresh independently numbered pfctl brackets and
complete same-Core public reads passed. Wrong callers poisoned neither the journal
nor the listener; this matrix needed no journal reset or listener replacement.

The new static fixture source/image and eight native image/header fingerprints
were verified. Root and native pipe round-trip preflights plus six authority/argument refusals
passed before long product builds. All existing ordinary checks, five public worker failures,
ten standalone worker checks, original marker archives and worker restoration,
failed-dispatch interlock, Core expiry and owned final shutdown passed. Counter
oracle, bootstrap rejection, configuration/PF/routes/services snapshots, source
closure, VM teardown and immutable base image passed. Exact executable/tool/header
hashes, ordered outcomes and preservation comparisons are in the sanitized receipt.
Private keys, inventories, process data and diagnostics stay local and ignored.

## Scope

This qualifies finite wrong-caller admission/cleanup and public/native resumption
under the reviewed listener boundary. It adds no product selector, public contract,
policy mutation, runtime dependency, installed service or recovery command. It does
not qualify authorized malformed/ancillary requests, a continuously active
collector during denial, arbitrary escaped processes/full confinement, active
normal worker/PF ioctl interruption, fault forwarding, sustained CPU/RSS/p95/flood
or hardware budgets, functional service health, browser/accessibility or full M1.
The aggregate PF pressure/meter and service failure profiles were not re-executed
here; their separate historical receipts retain their original tested scope.
