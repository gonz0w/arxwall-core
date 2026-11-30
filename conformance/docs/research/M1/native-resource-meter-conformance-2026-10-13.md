# Independent native process-resource meter qualification

Date: 2026-10-13. Scoped prerequisite research passed; performance acceptance
and full M1 remain open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `f124d1011ff138849884a500b5373cf776b7d8e5` |

The [sanitized receipt](native-resource-meter-conformance-2026-10-13.json) binds
actual execution to 294 frozen source files: Core 134,
Console 38 and Conformance 122. Core/Console
merge signatures and Conformance SSH signature/author DCO were verified. Selected
blobs matched committed source before and after execution; the evidence follow-up
changes documentation only. Private birth identities, PIDs, pointers, raw process/
role sample rows, credentials and paths are excluded. Startup paths are normalized.

All 129 native independent Test/Fuzz seed groups,
nineteen ordinary and eighteen PF checks passed. Host foundation, Go/race and
seven bounded fuzz targets passed (63 Python tests). Final foundation/Go and
targeted native Python/cross-build gates passed after strengthening C calibration
to include the live worker and tightening the typed calibration contract. Native
fuzz executes seeds; Core startup suites compile only. Historical receipts retain
their original candidates/scope and cannot be relabelled to qualify this profile.

Actual Core/CLI/helper CGo compilation used OpenBSD 7.9 AMD64, pinned Go 1.27.1
and base cc. Pure-Go Console/checker/component executables ran on that kernel.
QEMU TCG on the ARM64 host used four CPUs and 4096 MiB without host mounts. The
first-party meter used base libc/pthread and the actual compiler atomic/resource/
thread/sysctl/proc/time headers. Actual executable, native tool/library/header and
kernel hashes are retained. No new product runtime dependency or installed
service was added; only the owned disposable guest was exercised.

The oracle accepted canonical positive PIDs from known owned handles or fixed
selftest under root-only authority and stdio/ps pledge. KERN_PROC_PID required
exact native record size, matching PID, valid resource fields, stable start
identity and a live/non-stopped/non-traced process. Complete typed frames
contained current RSS pages, actual 4096-byte page size and byte conversion;
separate process user/system and summed CPU microseconds; private identity and
six credentials. Missing, malformed, replaced or decreasing samples never
became zero or a valid interval. A complete actual zero-CPU sample remained valid.

Controlled native calibration values describe this test process, not Core,
Console or helper performance:

| Calibration measurement | Observed value |
|---|---|
| Native page bytes | 4096 |
| Touched bytes | 8388608 |
| Observed RSS growth bytes | 8568832 |
| Worker CPU microseconds | 100000 |
| Live process CPU growth microseconds | 150000 |
| Joined process CPU growth microseconds | 150000 |

Every native page in the fixed allocation was touched and RSS growth exceeded
the required 4 MiB. A bounded worker accumulated at least 100 ms RUSAGE_THREAD
CPU. Atomic ready/alive/release markers established a live worker while process
CPU was sampled; a later joined-worker sample remained nondecreasing. Both
included the measured worker CPU within 1,000 us rounding tolerance. A separate
RUSAGE_SELF bracket contained the exact resulting KERN_PROC CPU sample. These
tests validate process rather than main-thread-only accounting, native units,
typed output and applicability; they are not percentage or latency measurements.

An owned root base sleep's current RSS bytes matched an independent fixed ps
RSS KiB bracket. Exact owned SIGTERM status-143 reaping passed, followed by
exit-one/empty-output refusal for the same reaped PID. Five native unprivileged,
zero-PID, noncanonical-PID, unknown and extra-argument invocations also refused
with empty diagnostics. Owned cleanup and bounded execution remained mandatory.

Actual owned Core/Console/PF helper received two samples each, separated by
100 ms. Every six-ID tuple matched 32767 for Core/Console or 32766 for the helper.
Private start identity/page size stayed exact and separate/total CPU counters
never decreased. Individual role rows and birth identities were discarded from
public evidence. This establishes that the oracle can sample those processes;
it does not compute a CPU percentage, combined peak RSS, p95 or passing budget.

All seventeen prior PF pressure/sandbox/accepted-session fault/stale/recovery
gates remained mandatory, alongside native ordinary API/CLI/full Console,
kernel/counter oracle preflight/refusals and checker/controller authority gates.
Config, rules, forwarding flags, enabled services and route topology were
unchanged; SSH can change counters. Bootstrap rejection, owned process/listener
cleanup, VM teardown, base-image integrity and unchanged selected inputs passed.

Conformance #83 is prerequisite research under #18. The declared small/stress
fixture, combined peak/transient-child/PSS/shared-page accounting, five-minute
idle CPU, ten-reader cached-page p95, sustained stress and physical AMD64 budgets
remain unexecuted. This requalifies no forwarding/history-fault, active-worker,
exhaustive confinement, hardware-throughput or browser/accessibility profile.
Conformance #18 retains both unchecked benchmark criteria and its #17 delivery
dependency; full M1 remains open. See the
[Test Design](../../testing/M1-native-resource-meter.md).
