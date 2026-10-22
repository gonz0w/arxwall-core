# Independently armed PF policy recovery

Status: **Proposed, for Core #44 review.** Date: 2026-10-16.
Extends [ADR 0002](0002-change-safety.md); detailed [EDD](../milestones/M2/EDD.md)
and [public plan contract](../contracts/change-plans-v1.md) are part of this decision.

Amendment 2026-10-22: [ADR 0029](0029-guardian-watchdog-boot.md) is adopted for
source implementation. The 120 seconds now bounds confirmation admission;
admitted durable settlement may finish afterward without competing rollback.
Qualified appliance watchdog reset and recovery-first boot supply the selected
failure direction. Hardware/reset/storage/boot behavior remains unqualified.

## Proposed decision

Use a dedicated recovery guardian, independent of Core/Console lifetime, to own
serialized activation, the durable journal, fixed deadline, explicit confirmation
and recovery. No M1 helper is extended with writes. No native execution occurs
in HTTP/templates; clients supply typed intent and expected authority, not files,
commands, executable paths, raw PF, descriptors or a requested root identity.

Before any mutation, durably retain the previous confirmed bundle and candidate,
then arm a monotonic 120-second deadline. Native activation and all-state clearing
must complete and be observed before reporting awaiting-confirmation. Confirmation
requires job/context/candidate bindings, a fresh trusted management-path receipt
and a separate explicit authenticated action. Reachability probes never confirm
by themselves. A controller death or lost response cannot disarm the guardian.

Select conservative **disconnect-all PF states** for every non-no-op activation
and recovery. Preview and acknowledgement must state this disruption. State
preservation/targeted revocation would require reliable old-rule/NAT attribution
and a separately qualified policy; no silent preserve option is offered. Old
sessions cannot stand in for a new path proof and cannot be restored by rollback.

The durable confirmed commit is the linearization point for both confirmed and
boot-persistent identity. Before confirmation admission, recovery selects the old
confirmed bundle only after old native work is proved retired. After admission,
uncertainty stops feeding and requires qualified watchdog/reset/boot resolution;
that execution must not race an in-process rollback against publication. A valid
surviving final commit selects the new confirmed bundle despite a lost reply;
old intent is selected only under qualified authority/lineage semantics, and an
ambiguous record blocks startup. Boot never grants a fresh confirmation timer.

## Native limits and implementation gates

[PF's transaction ioctl](https://man.openbsd.org/OpenBSD-7.9/pf.4) can switch
specified rulesets together; that is not an atomic transaction spanning state
clearing, disk records, interfaces, routes or services. [pfctl](https://man.openbsd.org/OpenBSD-7.9/pfctl.8)
documents syntax-only parsing and separate state-table flushing. The reload/flush
interval and interruption boundaries must be independently tested, including new
flows and both address families. Do not call the overall operation atomic.

The exact fixed native write primitive, process identities, permitted promises,
private guardian protocol and fresh-path verifier remain implementation gates
under Core #45. ADR 0029 selects a minimal root C guardian/watchdog direction.
A root resident Go server, unbounded root broker, installed
service or general FD handoff is not authorized by this proposal. Review the
concrete restricted boundary before implementation and keep failed native evidence.

Storage ordering follows verified file/namespace durability, informed by
[fsync(2)](https://man.openbsd.org/OpenBSD-7.9/fsync.2) and
[rename(2)](https://man.openbsd.org/OpenBSD-7.9/rename.2). Rename alone is not a
power-loss claim. Unsupported durability/boot semantics prevent qualification;
there is no “best effort” persistence fallback. No PF-disable, allow-all or
permanent management-bypass recovery path is proposed.
