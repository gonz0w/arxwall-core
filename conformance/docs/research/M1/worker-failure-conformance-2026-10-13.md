# Independent worker failure and recovery evidence

Date: 2026-10-13, America/Denver. Result: scoped native pass.
[Machine receipt](worker-failure-conformance-2026-10-13.json) and
[Test Design](../../testing/M1-worker-failure-matrix.md) identify the complete
consolidated deliverable under [Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17)
and [Core #43](https://github.com/gonz0w/arxwall-core/issues/43).
Both broader parent issues and full M1 acceptance remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | 168 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `b54e1641c56ef9718a7440b620065c85fe249b94` | 123 |

Every selected source blob matches its executed revision and current bytes
before/after qualification. The evidence follow-up changes documentation only.
OpenBSD 7.9 AMD64 ran under QEMU QEMU emulator version 11.1.1 TCG on ARM64, four virtual CPUs
and 4096 MiB, with isolated loopback SSH and no host mounts. Native Go/CGo was
1.27.1; Conformance and Console used hash-verified pure-Go cross-builds. The
receipt retains exact fixture/launcher/worker, executable, toolchain and header
hashes. Fixture preparation compiled Core suites; their test assertions were
neither executed nor borrowed as independent acceptance. Native fuzz ran seeds,
not mutations. These timings are functional fixture bounds, not benchmarks.

## Completed matrix

All 132 independent native Test/Fuzz seed
groups, 19 ordinary composition checks,
9 rule composition checks and ten
ordered worker matrix checks passed on the first candidate. Host required
checks, 61 Python tests, Go race tests, eight bounded fuzz targets and native
cross-builds passed. Historical receipts remain attached to their original scope.

| Injected fixed image | Required observed result |
|---|---|
| Close stdout, then stall | Exit 72 and empty output; elapsed at least 2.5 seconds and under nine seconds |
| Parent exits, descendant retains output | Same bounded timeout/no-fact result; reserved identity resolved |
| Oversized output | Exit 73; no accepted output |
| Complete frame, failed exit | Exit 74; no accepted output |
| Malformed frame, successful exit | Exit 75; no accepted output |
| Closed-output descendant | Exit zero and exact synthetic empty frame, accepted only after independent cleanup |
| Fork-cap refusal | Same exact synthetic result; fixture emits it only for EAGAIN, with independent cleanup |

The normal worker completed an independently bracketed native read before faults
and after each of the seven cases. Its canonical private frame contained exactly
five scanned rules and three labelled rows, preserving full uint64 counters.
Separate numbered native pfctl reads bounded every counter; duplicate labels
remained distinct by ordinal. No synthetic empty frame qualified native facts.

Before each image replacement and after owned launcher EOF/reaping, bounded
numeric ps inventory required absence of reserved real/effective UID/GID 32765.
Malformed/duplicate/oversized identity rows fail closed. Only literal prepared
root-owned, singly linked 0555 images can be installed; containing directories
are checked and all source/image hashes are frozen/rechecked. The controller
signals only an independently owned launcher handle on cancellation. It never
signals a PID discovered in inventory, nor proceeds after unresolved cleanup.

All four actual refusal profiles passed: unprivileged disposable invocation,
root without the disposable switch, unknown flag and extra argument. The original
normal jail-image hash was restored. Ordinary root refusal and unprivileged rule
controller refusal remained required. All config/PF/forwarding/service snapshots,
route topology, bootstrap-key rejection, selected inputs, owned product/listener
cleanup, VM teardown and base-image comparisons passed.

## Limits

This proves the fixed finite supervision failure/cleanup/relaunch matrix and
rechecks existing public rule composition at these candidates. The five failure
images return no accepted facts; the two descendant success images are controlled
synthetic results. Independent cleanup is checked before accepting output, not
instrumented at its emission instant. Peak process counts, exact hard limits,
exhaustive sandbox denials and arbitrary escaped identities/orphans are not
independently measured. No automatic recovery policy or installed service changed.

Active PF ioctl/rule dispatch interruption, public propagation of these injected
worker failures, dual-stack forwarding during these faults, sustained CPU/RSS/p95
budgets, hardware, browser/accessibility and complete M1 remain open. The aggregate
PF pressure profile was not rerun; its historical receipts retain their candidates.
