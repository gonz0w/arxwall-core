# Independent service command failure matrix

Date: 2026-10-14. Status: conformance implementation candidate.
Tracks [Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17)
and [Core #43](https://github.com/gonz0w/arxwall-core/issues/43).
Applies the reviewed [service packet](https://github.com/gonz0w/arxwall-core/blob/9cb27d09159c24e9177de93d9acbe9642e3e7b96/docs/milestones/M1/services/README.md),
[contract](https://github.com/gonz0w/arxwall-core/blob/9cb27d09159c24e9177de93d9acbe9642e3e7b96/docs/contracts/services-v1.md)
and [existing independent composition design](M1-service-composition.md).
Traceability: SVC-003/004/006, SVC-P03/C01/A01/N01;
M1 FAIL-01, LIMIT-01, CONTRACT-01, PRIV-01, RESTART-01, BUILD-01;
EW-005, EW-009, EW-010, EW-014.

This is one consolidated finite failure/recovery deliverable. It extends the
reviewed passive process observation boundary without a product command selector,
public contract change, new dependency or installation. Functional service health
and Core #42's remaining health scope need their separate reviewed design.

`make native-services` must execute all ordinary read/Console, aggregate PF and
mandatory independent Test/Fuzz seed gates, then seventeen ordered service gates.
The service controller keeps its original initial missing/denied, independent
native counts, authentication/selectors, one-original-response CLI, retention
window eviction, restart and owned shutdown gates. Its failure matrix is:

| Fixed private-jail case | Required public latest status |
|---|---|
| Silent live process through command deadline | timeout |
| Valid row followed by unfamiliar state | malformed-output |
| Execute permission denied | permission-denied |
| 4 MiB + 4 KiB on stdout | limit-exceeded |
| 4 MiB + 4 KiB on stderr | limit-exceeded |
| Actual native ps completes, fixture then exits 71 | native-error |
| Valid row followed by unterminated record | malformed-output |
| 16,385 complete accounting-name records | limit-exceeded |
| 4,097-byte record followed by newline | limit-exceeded |

All controlled text is synthetic failure input, never native expected facts.
Before the observation baseline, execute the seven bounded emission modes
independently inside the owned jail. Require exact bytes/stream/exit for controlled
outputs; the failed-exit path must reap a successful actual ps child, provide
nonempty newline-terminated native state rows and then exit exactly 71. Three
wrong fixed-argument invocations must exit 71 with no output. Preflight restores
native mode in a finally path and emits only a boolean and fixed mode names;
raw native inventory and multi-MiB streams never enter public evidence. Existing
silent-timeout and chmod-denial cases use the actual public runner; they are not
promoted from these bounded preflights.

Immediately before each mode/permission transition, select fresh independently
bracketed native counts, pause only the owned idle Core with corroborated native
identity/state/direct-child absence, change the fixed fixture and corroborate
resume. No HTTP request runs while Core is stopped. A racing active collection
fails preparation; no injected fault assertion is retried.

Each case must publish a later same-context generation with stale facts, its
exact status, no collecting flag, the complete predecessor row set/scope/count,
and original successful fact interval. The predecessor must have successful
native facts. Failed attempts cannot overlap the predecessor's completed attempt;
all attempt intervals are nonnegative and at most six seconds (native scheduling
allowance around the unchanged three-second command deadline). Timeout additionally
requires at least two seconds. Changed, partial, zeroed, retimed or relabelled
facts and a different/older context fail qualification.

Selected API and actual CLI must agree on the failed response and immediate
successful predecessor. Observe completed collection, then pause only the owned
Core process handle. Independent actual guest ps reads must corroborate its
UID/GID, stopped state and absence of direct children; resume and corroborate
running state. No discovered PID grants signalling authority. This is direct-child
cleanup evidence, not exhaustive escaped descendant discovery or proof of cleanup
at the exact publication instant.

Restore only the private-jail mode/permission and recover through the same Core
and credentials after every vector. Independent KERN_PROC counts before and after
actual native ps collection must agree with the selected public twelve rows.
Compare both the fresh recovery and its retained failure selection. Each next
case uses that recovered native predecessor, keeping explicit selections inside
the eight-generation window. Explicit refreshes are spaced 1.8 seconds, with pacing before each independent
count bracket, respecting the unchanged six-token/0.6-per-second public limiter.
A failure is not retried to pass; the existing four
normal count-bracket attempts allow ordinary native process churn only.

The distinct strict receipt kind requires all seventeen service gates in order,
complete bounded preflight names and every component/ordinary/PF/authority/source/
fixture-restoration/snapshot/bootstrap/VM/base gate. Old, partial, reordered,
duplicate-key or retagged receipts cannot qualify. Freeze clean signed candidates
and all selected source blobs, tool/header/binary hashes before execution.
Required host foundation/race/eight bounded fuzz/OpenBSD cross-build checks remain
separate from native tests; native execution includes fuzz seed cases only.

Only the root-owned disposable OpenBSD 7.9 AMD64 fixture is used. Product/count
processes stay UID/GID 32767 with empty groups; root changes fixed owned jail
files and supervises known process handles. The guest /bin/ps is unchanged.
Complete jail images, mode, executable permission and credential removal are
rechecked; existing configuration/PF/routes/service-name snapshots and teardown
remain mandatory. No live gateway, NAS or compute service is exercised.

This does not execute Console's service view/browser acceptance, every collector
status, arbitrary descendant confinement, active rule-worker/PF ioctl faults,
dual-stack forwarding under service faults, sustained resources, installed service
recovery, functional health or full M1 acceptance. Historical receipts retain their
original candidates and scope. Native qualification is recorded separately.

The [2026-10-14 native evidence](../research/M1/service-command-failure-conformance-2026-10-14.md)
records the complete passing profile and both earlier failed source candidates,
including their successful restoration/preservation/teardown gates.
