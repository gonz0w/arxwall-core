# Active fixed-worker dispatch interruption

Status: implemented with scoped [native evidence](../research/M1/active-rule-dispatch-conformance-2026-10-14.md)
at the named candidate; broad acceptance remains open.
Tracks Conformance #17 and Core #43 under M1 PRIV-01, FAIL-01, LIMIT-01,
CONTRACT-01, NATIVE-01 and BUILD-01 subsets. Design: Core ADR 0017/0019,
RL-07/08/09 and existing [public worker failures](M1-public-worker-failures.md).

Extend `make native-rules` with one grouped active-dispatch fault, public stale
retention and explicit owned recovery. Use the existing hash-verified build-time
fixture 1 and actual native supervisor. Its leaf closes output and stalls while
holding the inherited read-only PF descriptor. It does not call the normal
collector or execute a PF ioctl. All ordinary native fact baselines and recoveries
use the restored actual worker with independently numbered pfctl brackets.

The subsequent [active request cohort](M1-active-request-cohort.md) adds 24
authenticated refreshes and eight pinned cursor-page reads between the initial
and repeat native worker witnesses. It requires coalescing, explicit throttling,
all selected facts unchanged and bounded joined requests. Its new candidate
receipt is separate from this profile's historical 32-check qualification.

| Mandatory check | Required evidence |
|---|---|
| rules-active-dispatch-native-lineage-and-readonly-pf-witness | Actual permitted same-Core dispatch; root owned listener with exactly one supervisor and its single leaf under reserved real/effective UID/GID 32765; two kernel-filtered /dev/pf rows, matching character vnode/device, FD 3 read-only in both roles; leaf numeric descriptors exactly 0/2/3, proving its output is closed; marked journal; same actors/capabilities rechecked immediately before injection |
| rules-active-dispatch-listener-kill-survivor-cleanup-and-stale-interlock | SIGKILL/reap only the independently owned listener exec.Cmd, with signal-specific wait status; same supervisor reparented to init and same live leaf/capabilities witnessed once after death; no controller signal to either discovered PID; natural actual supervisor deadline resolves both within a six-second observation budget; fixed entry/worker and reserved real/effective identities absent; same safe journal inode retains !; same-Core OS ready and exact native rule facts/times/scope/scanned/count across selected API/CLI/full/fragment Console/all limit-one pages; previous selection immutable; restart refuses even after owned socket removal |
| rules-active-dispatch-explicit-archive-and-native-public-recovery | Corroborated idle Core pause and resolved actors before exclusive safe journal archive; intact original inode renamed to fixed dispatch-fault-1.state, distinct empty state created with O_EXCL; original actual worker hash restored; explicit owned listener start, same-Core resume and fresh native/public/page recovery; failed selection immutable and original archive inode/byte preserved; driver independently requires final archive hash |

Before the fault, bracket actual collection in temporal order, drain the healthy
listener, then select the final retained facts after idle. Corroborate the owned
Core's numeric identity/stopped state/direct-child absence before installation;
no HTTP runs while paused. Reserved worker IDs must be absent before installing
the one fixed image. Resume and explicit refresh start actual authenticated
connected admission and the actual static Go/CGo supervisor/fixture leaf.

Passive ps inventories validate numeric fields, unique IDs, exact role identities,
accounting names and direct lineage, rejecting extra or ambiguous workers and
unknown listener children. Discovery polls only establish the precondition within two
seconds. Once the fault is injected it is never retried. The same actors must be
observed live after listener death; merely finding no processes does not prove
that an active worker was interrupted. Read-only fstat uses the actual fixed
/dev/pf operand, not a guessed device name; [OpenBSD's fstat implementation](https://github.com/openbsd/src/blob/master/usr.bin/fstat/fstat.c)
filters that vnode and emits numeric access/descriptor properties. Exact header,
fixed NAME, PID/FD/access/mode/vnode identity and cohort cardinality are required.
Only known close/pledge metadata flags may accompany read access; write access or
unknown flags fail. Private rows, IDs and vnode/PCB details never enter evidence.

Only the listener's existing owned process handle authorizes SIGKILL. Discovered
supervisor/leaf IDs are used for passive validation only. The actual supervisor
resolves its own fixed stalled child/group; its existing deadline is unchanged.
An unresolved or unknown actor refuses reconciliation. The existing Root-only,
no-follow, exclusive flock, exact single-link/authority/type/byte/same-inode archive
checks remain mandatory; this is explicit disposable-fixture reconciliation, not
a product reset or automatic worker replacement. Any failure aborts qualification
and relies on owned VM teardown rather than signalling discovered actors.

Portable regressions reject substituted/duplicated/extra identity and lineage,
false reparenting, displaced/writable/foreign PF descriptors and lost/cleared
archive evidence. Full native qualification requires every independent Test/Fuzz
seed group, nineteen ordinary, thirty-two ordered public rule and ten standalone
worker checks; all prior peer/admission/worker rows/archives, authority preflights,
source closure, configuration/PF/routes/services snapshots, owned teardown and
immutable base image remain mandatory. Core preparation is reused; Core test
assertions are not run or borrowed. Host race, eight bounded fuzz and cross-build
checks remain separate from native qualification.

This records finite snapshots and bounded cleanup of a trusted fixed fixture.
It does not establish continuous/exhaustive confinement, normal collector/PF ioctl
interruption, hostile/escaped descendants or root containment, arbitrary kernel
hang/watchdog recovery, management-failure forwarding, sustained resource/flood/
fairness/hardware budgets, functional service health, browser/install or full M1.
The separate forwarding profiles and historical component receipts retain their
original candidates and scope. No live lab host, service or native policy change.

The existing idle-listener outage baseline also drains a fresh healthy dispatch
before selecting final retained facts inside temporally ordered native brackets.
A periodic collection completing after an earlier immutable selection must not
be mistaken for changed retained facts. Exact stale/pinned comparisons remain;
no retry, counter retiming or fallback is added. Both that precondition and active
witness report precise fixed substages, never private rows or IDs.
