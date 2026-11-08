# Active fixed-worker dispatch interruption evidence

Date: 2026-10-14, America/Denver. Result: scoped native pass.
[Machine receipt](active-rule-dispatch-conformance-2026-10-14.json),
[Test Design](../../testing/M1-active-rule-dispatch.md),
[Conformance PR #90](https://github.com/gonz0w/arxwall-conformance/pull/90).
Advances Conformance #17 and Core #43. Broad acceptance and full M1 remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `3ac4e2426688a0cf8f89fe16c02e0975bb7589c3` | 169 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `dd2d5a79c2fd285b4d82772f3d7a8baf1f5eec51` | 139 |

The complete native profile passed at the signed clean candidate. Every selected
source blob matched its recorded Git revision and current bytes before/after
qualification. Signature/DCO verified. The later signed evidence-only follow-up
changes no selected input and does not upgrade the executed candidate. Historical
receipts retain their original revisions and scope.

The first attempt at `5bc948e1de66568d4100eab01c2d91279d7c3473`
failed at the existing rules-listener-outage-retains-stale-facts gate, before
the new active-dispatch fault executed. Components, ordinary reads, standalone
workers, source/configuration preservation, owned VM teardown and base image
checks passed. The original diagnostic did not isolate its exact failed substep.
Source review found that a completed periodic collection could legitimately
supersede the earlier selected retained facts. The signed repair drains a fresh
healthy listener before selecting final retained facts within temporally ordered
native brackets, preserves the exact stale/pinned comparisons and adds fixed
failure substages. No product behavior or acceptance assertion was waived.

## Results

All 151 mandatory independent Test/Fuzz
seed groups, 19 ordinary,
32 public rule and
10 standalone worker checks passed.
Host foundation, 70 Python tests, Go/pure-Go/vet, whole-suite race, eight bounded
fuzz targets and OpenBSD cross-build gates passed. Native mutation fuzzing and
borrowed Core test assertions are not claimed. The owned isolated OpenBSD 7.9
AMD64 guest used QEMU TCG on ARM64, four virtual CPUs and 4096 MiB; this is
functional qualification, not a hardware/resource performance result.

Actual native counter reads bracketed a fresh successful collection in temporal
order. The owned healthy listener was drained before selecting the final retained
facts. Native owned-Core identity/stopped state/direct-child observations
corroborated pause/resume; no HTTP ran while paused. The existing fixed build-time
fixture 1 was hash verified and installed only with the exclusive worker identity
absent. Same-Core authenticated refresh launched the actual fixed entry, real
Go/CGo supervisor and controlled leaf. The leaf closes output and stalls with
its inherited PF handle; it does not run the normal collector or a PF ioctl.

Native numeric process inventories showed exactly the owned root listener,
its single supervisor and the supervisor's single leaf, both worker roles with
real/effective UID/GID 32765. An actual /dev/pf-filtered fstat read required two
matching character-device/vnode rows, read-only FD 3 in those exact roles. The
leaf held exactly numeric descriptors 0/2/3, corroborating closed output. The
same actors/capabilities and marked journal were rechecked immediately before
injection. These private snapshots never authorize a discovered PID signal.

The controller SIGKILLed only its owned listener exec.Cmd and required a matching
signal-specific reap. The same live supervisor, now reparented to init, and same
leaf/read-only PF capabilities were observed after listener death. An idle or
already-finished dispatch could not pass this gate. The controller sent neither
worker a signal. The actual supervisor's unchanged three-second collection and
owned cleanup budgets resolved its controlled stalled child/group; bounded
independent fixed-entry/worker inventories and reserved real/effective identity
absence passed within the six-second observation budget. Finite snapshots do
not establish continuous or exhaustive process/capability containment.

The safe original journal inode retained exact !, and same-Core OS stayed ready.
New stale/native-error retained exact native rows, scope, scanned/count and
successful fact times. Selected API, actual CLI, full/qualified fragment Console
and all limit-one pages agreed for previous and failed selections, including
honest read-time freshness. No richer public failure code was inferred from
closed transport. Restart refused even after owned socket removal.

Only after resolved actors and corroborated idle Core pause did explicit root
fixture reconciliation exclusively lock/validate the safe same marker inode,
rename it intact to fixed dispatch-fault-1.state and create distinct empty state
with O_EXCL. It never truncated the failed inode. The original actual worker
image was restored/hash verified; a new owned listener and the same Core/credentials
recovered through fresh independent PF brackets and all public consumers/pages.
The failed selection and archived original inode/byte remained immutable. The
driver independently verified the final archive hash after all public checks.
No product reset, automatic replacement or native policy write was introduced.

All prior nineteen ordinary checks, 192 wrong-peer denials, eight actual admission
failure/send/closure rows, five public worker failures, ten standalone worker
checks, five worker archives/eight admission archives, original image restoration,
failed-dispatch marker, Core expiry and owned shutdown passed. Native fixture/
pipe/rights/argument/authority and counter-oracle refusals, bootstrap rejection,
all source closures, native PF/configuration/routes/services snapshots, owned VM
teardown and immutable base image passed. The sanitized receipt contains the
ordered outcomes and artifact/tool/header/source hashes. Credentials, raw native
inventories, PIDs/inodes/PCB values and diagnostics remain private and ignored.

## Limits

This qualifies listener death during a controlled active fixed-worker dispatch,
actual supervisor cleanup, retained public facts/interlocks and explicit owned
recovery. It does not qualify the normal collector/PF ioctl being interrupted,
continuous/exhaustive confinement, hostile root/same-UID or escaped descendants,
uninterruptible kernel hangs/watchdog recovery, management-failure forwarding,
sustained CPU/RSS/p95/flood/fairness/hardware budgets, functional service health,
browser/accessibility/install or full M1. The kernel descriptor witness proves
read-only vnode handles at the recorded observations, not every syscall or every
reference lifetime. Discovery precedes injection; the injected fault is never
retried. No live lab gateway, NAS, compute or installed service changed.
Aggregate PF/meter/service/forwarding profiles and Core's component assertions
were not rerun; their historical receipts retain their own candidate scope.
