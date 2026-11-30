# Independent rule-listener caller denial matrix

Date: 2026-10-14. Status: conformance implementation candidate.
Tracks [Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17)
and [Core #43](https://github.com/gonz0w/arxwall-core/issues/43).
Applies reviewed [ADR 0019](https://github.com/gonz0w/arxwall-core/blob/9cb27d09159c24e9177de93d9acbe9642e3e7b96/docs/adr/0019-fixed-rule-listener-dispatch.md),
[RL-05/09](https://github.com/gonz0w/arxwall-core/blob/9cb27d09159c24e9177de93d9acbe9642e3e7b96/docs/milestones/M1/pf-listener-TDD.md),
M1 PRIV-01, LIMIT-01, CONTRACT-01, NOCHANGE-01 and BUILD-01.
This is one grouped finite caller-denial deliverable, with no per-vector issues.

| Fixed profile | Why connection is possible | Why dispatch must be denied |
|---|---|---|
| UID 32764 / primary GID 65534 / empty supplementary groups | Socket directory and socket group access | UID differs from allowed 65534 |
| UID/GID 32764 / supplementary group 65534 | Supplementary socket-group access | Both primary peer IDs differ |
| UID 65534 / primary GID 32764 / supplementary group 65534 | Supplementary socket-group access | Primary GID differs from allowed 65534 |

The independent original base-C probe requires root, OpenBSD 7.9 AMD64, exact
arguments and the expected inherited descriptor shape. It then permanently drops
all real/effective/saved IDs and supplementary groups to one fixed profile and
corroborates the actual resulting identities. No command, UID/GID, socket path,
request or payload can be supplied by a product caller. The test-only program
connects only to the owned fixed rule-listener socket and confirms a root peer.
Successful connect demonstrates native filesystem access. A permission error is
not accepted as a successful peer-credential denial.

Each profile performs 32 connections, writes zero bytes and passes no descriptors.
Every connection must receive genuine zero-byte server EOF with no ancillary data,
truncation or substituted facts, before a shared two-second connect/read budget.
The client closes its own socket and requires its original descriptor count after
each denial. A client deadline, error/reset, received byte, passed capability or
leak fails the entire profile. Whole serial launches have the existing 25-second
owned command bound; no failed denial is retried.

The mixed cohort runs three owned probe processes. Each acknowledges readiness
only after its permanent credential drop and verified inherited root-created FIFO endpoint with native O_RDWR access mode.
OpenBSD pipes carry read/write flags on both endpoints; this does not grant a file,
PF or socket capability. The trusted fixed probe only reads the release byte and
closes the endpoint. The controller supplies the read side from its own os.Pipe.
[OpenBSD pipe implementation](https://github.com/openbsd/src/blob/master/sys/kern/sys_pipe.c)
explains the flags; qualification additionally requires an actual native
pipe create/type/owner/mode/write/read/close round-trip preflight.
All three acknowledgements precede any release. The root controller releases the
fixed one-byte barrier, closes its writers and requires all three complete bounded
32-denial receipts and clean reaping within twenty seconds. This establishes
concurrent prepared process lifetimes; it does not assert that every short-lived
socket is simultaneously live, prove fairness or supply a throughput budget.
Unexpected/withheld readiness, incomplete/oversized output, invalid results and
cancellation must fail with owned group cleanup. The private executable seam in
portable regressions is never a native/product command selector.

Before native denial checks, retain the original successful selection from the
preceding actual ruleStable collection bracket. Later native counter reads cannot
retroactively bracket earlier cached facts. Observe idle collection and pause only the owned Core handle. Native UID/GID,
stopped state and direct-child checks corroborate the pause. No HTTP request runs
while Core is stopped. Capture the same live listener's exact slots 0–4 and native
fstat properties; its named root-only empty single-link journal and root-owned
0660 group socket must be safe and have stable inode/authority/type/size.
Reserved real/effective UID/GID 32764 and worker 32765 must be absent.

After each serial profile and the mixed cohort require the identical owned
listener descriptor properties, empty unchanged journal, unchanged socket,
observed listener direct-child absence, reserved identity cleanup and still-stopped
owned Core. Descriptor counts alone cannot hide changed slots or capabilities.
Native raw rows, process IDs, inode/PCB values and descriptor properties stay
private. Snapshot absence is not exhaustive continuous process/privilege proof;
source control-flow and these independent observations have their stated scope.

Resume and corroborate the same Core. The frozen successful selected API, actual
CLI, full/fragment Console and limit-one pages must retain all immutable facts and
attempt metadata; read-time freshness may project the state to stale. Then require
fresh independently numbered pfctl brackets and complete same-Core API/CLI/Console/
pages. Wrong peers cannot poison the journal or force listener replacement/reset.
No product policy, contract, recovery operation or dependency is introduced.

`make native-rules` requires a distinct twenty-check public-rule receipt, all
existing nineteen ordinary checks, ten standalone worker checks and every
mandatory independent Test/Fuzz seed group. Three serial plus three mixed result
rows are exact, ordered, integer-typed public phase/mode/count records (192 total
denials). Old, partial, retagged, reordered or contradictory receipts cannot
qualify. The fixture's root and native pipe round-trip preflights plus six authority/argument refusals must pass
before long product builds, with source/binary/base-header fingerprints frozen.

All prior five public worker failures, intact marker archives, original worker
restoration, failed-dispatch interlock, cache restart/expiry, owned shutdown,
source closure, configuration/PF/routes/services snapshots, bootstrap refusal,
VM teardown and immutable base-image gates remain mandatory. Required foundation,
race/eight bounded fuzz/cross-build checks are separate from native qualification.
Native component fuzz executes seeds only; Core infrastructure supplies builds,
not borrowed product assertions. Publish exact signed candidates and sanitized
receipts, retaining failed attempts and incomplete scopes.

Only owned disposable fixtures are exercised. Authorized malformed/ancillary
requests, denial under a continuously active collector, hostile/arbitrary escaped
processes, active normal worker/PF ioctl interruption, sustained floods/resources,
fault forwarding, functional service health, installed/browser/hardware and full
M1 acceptance remain separate. Aggregate PF pressure and service-failure receipts
retain their original profile scope; this rule run does not re-execute them.

The [2026-10-14 native evidence](../research/M1/rule-peer-denial-conformance-2026-10-14.md)
records the complete passing matrix and both earlier failed candidates at exact
signed revisions, with their preservation and owned teardown gates.
