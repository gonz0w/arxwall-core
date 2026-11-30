# Public worker failure and controlled fixture recovery evidence

Date: 2026-10-13, America/Denver. Result: scoped native pass.
[Machine receipt](public-worker-failure-conformance-2026-10-13.json),
[Test Design](../../testing/M1-public-worker-failures.md) and
[fixture reconciliation decision](../../decisions/0005-owned-rule-fixture-reconciliation.md).
This consolidated deliverable advances Conformance #17 and Core #43; both broad
acceptance criteria and complete M1 remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `9cb27d09159c24e9177de93d9acbe9642e3e7b96` | 168 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `b6cd2ecdfcedb433826a3d53cb73a6ddd2cd10a6` | 129 |

All selected source blobs matched their Git revisions and current bytes before/
after qualification. The evidence follow-up changes documentation only. Actual
native OpenBSD 7.9 AMD64 used QEMU QEMU emulator version 11.1.1 TCG on ARM64, four virtual
CPUs and 4096 MiB, isolated loopback SSH and no host mounts. Native Go/CGo was
1.27.1; the independent checker and Console were verified pure-Go cross-builds.
Core fixture preparation compiled its suites; their assertions were not executed
or borrowed. Native fuzz ran seeds, not mutation campaigns. Historical receipts
retain their original tested candidates and scope.

## Complete grouped result

All 138 independent native Test/Fuzz seed
groups, 19 ordinary checks, fifteen
public rule checks and ten standalone worker checks passed. Required host checks,
65 Python regressions, Go race and all eight bounded fuzz targets passed.

The five fixed build-time images exercise closed-output stall, output-holding
descendant, oversized output, complete frame with failed exit and malformed frame
with successful exit. Each failed through the actual fixed entry/supervisor/
listener and same running unprivileged Core. Every selected failure reported
honest stale/native-error, preserved exact native rows/scope/scanned/count and
successful fact timestamps, and retained usable OS facts. The closed transport
does not expose the supervisor's typed reason; no public timeout/limit/malformed
status was invented. No partial, synthetic empty or retimed facts were accepted.

Selected API/CLI/full/qualified fragment Console, all limit-one pages and older
pinned snapshots agreed. Normal reads before each transition and after each
recovery were bracketed by independent numbered pfctl counters. The frozen
predecessor may already be stale while the healthy listener is drained; its
last successful native facts remain independently bracketed and exact. Selected
read-time age is allowed to change presentation state, while all immutable facts/
attempt metadata remain fixed. Injected failure assertions were not retried.

For every case the owned listener exited 70 and was reaped. Independent numeric
native ps required reserved real/effective worker UID/GID absence. The original
marker remained `!`, and restart still refused with exit 70 after owned socket
removal. Only the independently owned Core handle was stopped/resumed during
fixture transitions; native identity, stopped state and childlessness corroborated
the pause, and the same process/credentials recovered afterward.

The explicit trusted root controller locked the original safe root-owned singly
linked 0600 marker, checked its named/held inode and exact byte, and renamed it to
a fixed absent archive. It exclusively created a distinct new empty marker
without truncating or overwriting the old one. Every archived inode/metadata/byte
was rechecked, then every archive and the restored original worker image was
hashed independently after the complete public profile. The final original
single-failed-dispatch gate still retained its own `!` marker at shutdown.

All ten standalone failure/cleanup/recovery checks, four worker authority/argument
refusals, ordinary root refusal, rule-controller unprivileged refusal, independent
counter oracle, original image/archive preservation, config/PF/route/service
snapshots, bootstrap rejection, source closure, owned cleanup, VM teardown and
base-image comparison passed. Exact binaries, toolchain/header and
selected input hashes are in the sanitized receipt; raw rows/PIDs/inodes/keys and
private diagnostics remain excluded.

## Scope

This qualifies five finite denied-worker public propagation cases and explicit
owned fixture reconciliation. It adds no product reset endpoint/command, installed
service or automated recovery. The original failed markers remain intact until
owned VM teardown. It does not interrupt an active native PF ioctl or normal
collector, prove arbitrary escaped identities/orphan discovery/exhaustive
confinement, qualify dual-stack forwarding under these faults, measure sustained
RSS/CPU/p95/hardware budgets, execute browser/accessibility gates or complete M1.
The aggregate PF pressure/resource-meter profile was not rerun in this rule
qualification; its historical receipts retain their original scope.
