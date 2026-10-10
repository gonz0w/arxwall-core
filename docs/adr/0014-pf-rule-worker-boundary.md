# ADR 0014: Fixed one-shot PF rule worker boundary

Status: Proposed architecture; disposable C primitive experiment only.
Date: 2026-10-10. Related: [reader](0013-pf-labelled-rule-reader.md),
[Test Design](../milestones/M1/pf-worker-TDD.md).

## Decision and implementation boundary

Keep the aggregate helper unchanged. Its permanent `stdio unix recvfd pf` pledge
cannot collect rule counters. Propose a separate fixed worker supervisor, started
explicitly on a disposable target, that retains an O_RDONLY PF descriptor after
permanent ID drop. A fresh executable performs one bounded collection, closes PF,
then pledges `stdio` before returning sanitized facts. The supervisor enforces the
whole process deadline and output ceiling, and accepts facts only after successful
exit and complete validated output. No worker execution belongs in HTTP handlers.

This PR supplies an architecture experiment in `tools/native-helper/worker-*.c`
and `make native-worker`, not a product supervisor, CLI, socket or Go collector.
The C child acquires/releases a fixed main-rule ticket; the existing Go reader
regressions independently check actual counters. Its literal failure modes and
synthetic success frame are test fixtures, never a proposed production interface.
No runtime library or external application is added.

## Exec and startup confinement

OpenBSD [pledge](https://man.openbsd.org/OpenBSD-7.9/pledge.2) permits a fresh image
to start without pledge when execpromises has never been set. A fork alone cannot
undo the supervisor's pledge. With this fresh-image path,
[upstream exec code](https://github.com/openbsd/src/blob/master/sys/kern/kern_exec.c)
also clears unveil. Do not assume an inherited empty view confines Go runtime or
dynamic-loader startup. Upstream source is guidance; the pinned native experiment
must demonstrate the transition.

Use a root-owned immutable jail that survives exec. Before dropping IDs, open PF
with O_RDONLY/O_CLOEXEC/O_NOFOLLOW, neutralize stdin/stderr using already opened
/dev/null, close unrelated descriptors, establish the jail and `chdir("/")`,
remove supplementary groups, set and verify all UID/GID identities, and impose
hard descriptor/core limits before executing any worker runtime. Retain no outside
cwd/directory descriptor. The supervisor unveils exactly the fixed worker path
for execution, locks unveil and pledges `stdio proc exec`. It does not retain
`pf`, path reads/writes, network creation, identity or unveil promises.

The experiment uses a static base-C child and a jail with only that executable
and one public sentinel. The sentinel proves that exec resets unveil while the
jail persists; the child immediately installs/locks its own empty unveil. A
product jail should contain no sentinel, devices, shell, configuration or secrets.
Root-owned ancestors, regular non-set-ID binaries, immutable file ownership and
symlink/race refusal require product startup validation. The experiment's fixed
prepared fixture does not test those validation failures.

The proposed Go/CGo child must qualify static native linking and runtime startup
inside this minimal jail before selection. Dynamic-loader paths or shared-library
copies are not implicitly approved. If static startup cannot satisfy the boundary,
revise the design and qualify a different exact runtime closure. The current
experiment proves C primitives only; it does not qualify Go startup in a jail.

## Capability handoff and budgets

The supervisor passes only fixed PF descriptor 3, null stdin/stderr and a private
output pipe to each child, with fixed argv and clean environment. No caller
payload, accepted socket or diagnostics reach the unpledged phase. Parent PF is
close-on-exec; only the child clears that flag for its owned inherited copy. The
supervisor serializes children and never performs PF ioctls. Parent and child
share a dedicated unprivileged identity distinct from Core and the aggregate
helper; no setuid executable or retained root supervisor is proposed.

A process deadline covers startup, collection, output and exit. The experiment
uses one second and a 128 KiB output ceiling to exercise failure promptly. Product
collection retains M1's three-second deadline; the precise private frame and
worst-case escaped-label size need independent contract vectors before wiring.
The existing 256-byte aggregate seqpacket response must not be reused for up to
512 rows. A separate typed/framed transport must qualify native buffer behavior,
UID admission, descriptor rejection and bounded parsing before public integration.

Drain the pipe while the child runs; require EOF, successful exit and the exact
validated frame before returning facts. Timeout/overflow triggers SIGKILL and
wait/reap. EOF is not successful exit. The native fixture separately tests a
stall, overflow, valid output with failing exit, and incomplete successful output.
A bounded cleanup watchdog terminates the supervisor if reaping stalls. A kernel
operation in uninterruptible sleep may remain pending despite SIGKILL; do not
claim this experiment proves recovery from an actual kernel hang or permits
unbounded replacement workers. Product startup must enforce a single supervisor;
cleanup failure makes the capability unavailable until operator recovery.

## Residual exposure and follow-up

The unpledged phase still has broader syscall access than the aggregate helper.
Chroot and empty unveil restrict filesystem paths, not sockets or all PF ioctls.
O_RDONLY blocks mutations but a compromised child could read other PF data,
create anonymous network sockets or signal its same-UID supervisor. The fixed
program accepts no external input during this phase; the parent deadline limits
normal stalls, not arbitrary kernel compromise. Same-UID signalling is an
availability risk, and this candidate does not assert isolation from a compromised
same-UID process. Keep the dedicated identity exclusive and expose no listener
until its separate admission threat model is reviewed.

Next qualify actual Go/CGo startup and inherited descriptor ownership, then the
production supervisor and strict worker frame/failure lifecycle. Only afterward
add caller-verified transport, shared cache/API/CLI and accessible Console views.
Each step retains independent no-change evidence; no service installation, live
appliance change or complete M1 acceptance is authorized by this experiment.
