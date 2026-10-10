# ADR 0019: Fixed foreground rule listener and serialized dispatch

Status: Proposed decision; foreground implementation component qualified. Date: 2026-10-10.
Related: [connected transport](0018-connected-pf-rule-transport.md),
[Test Design](../milestones/M1/pf-listener-TDD.md).
Evidence: [native component results](../research/M1/pf-listener-2026-10-10.md).

## Fixed listener and ownership

Add a foreground base-libc root listener, without service installation or a Core
integration. Require no arguments, OpenBSD 7.9 AMD64 and all root UID/GID values.
Close inherited descriptors above stderr, neutralize stdio, and set hard NOFILE
128, CORE 0 and NPROC 32. Use the experimental caller UID/GID 65534 and existing
exclusive worker UID/GID 32765. Production account provisioning remains open.

Operator-provisioned fixed paths are:

- `/var/run/arxwall-rule-read`: root:65534, exact mode 0710; socket `read.sock`
  must be absent. Create root:65534 mode 0660 Unix stream, backlog eight.
- `/var/db/arxwall-rule`: root:root, mode 0700; existing `dispatch.state` must
  be empty, root:root, regular single-link mode 0600. Never create/replace it.
- `/usr/libexec/arxwall-rule-read`: root:root regular single-link mode 0555,
  bounded static PIE AMD64 ELF, with root-owned safe ancestors. It is ADR 0018's
  fixed connected C entry linked statically with base libc.

Keep OpenBSD's static C PIE build profile: require ET_DYN, executable entry/load
bounds, no PT_INTERP, one bounded and terminated self-relocation table, and no
DT_NEEDED, auxiliary/filter library dependency or text-relocation tag. This is a
separate fixed C-image profile; the previous Go worker still requires ET_EXEC and
rejects all PT_DYNAMIC metadata. Neither shape check establishes provenance;
root ownership, immutable running files and the recorded build remain trusted.
The [OpenBSD PIE design](https://www.openbsd.org/papers/asiabsdcon2015-pie-paper.pdf)
explains its address-randomization rationale. No non-PIE override is introduced.

Walk root-owned non-writable ancestors through no-follow directory descriptors.
The final socket directory alone has the specified caller group/mode. Bind
relative to its held descriptor, require the inherited directory group and validate
the created socket, then close outside
directory/image handles. Take nonblocking exclusive flock on the existing state
inode for the whole listener lifetime; refuse any existing socket, including a
stale one. Never unlink a socket automatically. Parent keeps only the regular
state descriptor and bound listener above stdio. Operator-owned namespace and
immutable executable/jail/state inodes are trusted while running.

## Pledged parent and serialized child

Lock unveil to execution of the one fixed C entry, then pledge
`stdio unix proc exec` with unset execpromises. The persistent parent never opens
PF, reads request bytes/rights, enters a jail, changes IDs or emits facts. Retained
root authority is needed for the fixed child startup; the `exec` transition is an
explicit trusted privileged capability. Unveil/pledge do not make a compromised
root forker harmless. Broader hostile-root containment is not claimed.

Accept only while idle, one connection at a time; verify kernel UID/GID before
any dispatch. Wrong peers are closed without receiving data or marking state.
Kernel backlog eight is a configured queue limit, not a flood/performance claim.
For an allowed peer, persist a single `!` byte with pwrite and fsync **before
fork**. Child sets a new session, maps only the accepted connection to FD 3,
closes from 4 upward (including state/listener references), resets control signal
handlers/mask, and execs the validated fixed static C entry with only LANG=C and
LC_ALL=C. Fresh exec resets the inherited restrictions; ADR 0018 then authenticates
again and runs unchanged fixed admission/jail/supervisor/collector startup.
No path/operation/environment/argv comes from the caller.

Parent closes its accepted connection reference immediately and waits for that
exact child. No second read is launched before a zero exit and reap. Only then
truncate the marker to zero and fsync before accepting again. Worker/owner cleanup
is supplied by the already qualified successful one-shot entry, not inferred from
flock release or response EOF. Responses travel directly from the one-shot parent
to the connected client; the listener does not parse/store native counters.

## Fail-stop and operator reconciliation

Any accepted-child failure (including malformed authorized requests), signal,
launch/wait/closure/state error or twelve-second dispatch timeout stops the
listener with the nonempty marker retained. There is no replacement loop. Keep
the PID waitable with waitid WNOWAIT until the final timeout signal, then bounded
reap; never signal a reaped PID. The listener can kill its direct child, but that
is not proof that the separately grouped collector or escaped descendants died.
Unresolved cleanup retains the interlock and requires operator reconciliation.

SIGINT/SIGTERM ask for graceful stop: while idle close and exit; while dispatching
wait for successful completion within the same budget, then close and exit. A
SIGKILL during dispatch leaves the synced marker. On a fresh start any nonempty
state is refused even after the old process/lock disappears. State lives in
`/var/db`, not transient `/var/run`. Startup cannot turn unknown/corrupt/nonempty
state into ready. Socket and state cleanup are explicit root operator actions,
after reconciling all old processes/capabilities and the exclusive worker identity.
This increment provides no reset endpoint, cleanup command or automated recovery.

Fsync orders the handoff against process death on the recorded native filesystem.
Power-loss, faulty media/filesystem and boot/service recovery need separate tests;
this is not a storage durability guarantee. Failure before a durable mark launches
no child. Failure clearing after a successfully reaped child can stop availability,
but cannot leave an executing dispatched child behind that clear.

A same-identity authorized client can intentionally fault the service; the
conservative policy prioritizes explicit reconciliation over automatic replacement.
A client may receive a valid completed observation before a later listener/state
failure; cached fact freshness and current service readiness remain distinct.
Persistent admission quotas, hardware budgets, fatal-kernel-hang recovery, hostile
same-UID/group escape, packaged service/accounts and public rule consumption remain
open. Aggregate helper promises and public management contracts are unchanged.
