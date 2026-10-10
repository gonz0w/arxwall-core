# ADR 0017: Fixed foreground PF rule supervision

Status: Proposed implementation component. Date: 2026-10-10.
Related: [startup validation](0016-rule-worker-startup-validation.md),
[Test Design](../milestones/M1/pf-supervision-TDD.md).

## Entry and ownership

Add a base-libc `native/pfrule/launcher.c` and static Go/CGo
`cmd/arxwall-rule-worker` for one foreground collection. No listener, service
installation, Core integration or replacement loop is selected. Root startup
accepts no arguments and uses ADR 0016's fixed validated jail and exclusive
owner lock. Set hard/soft NOFILE 128, CORE 0 and NPROC 32; open read-only PF at
descriptor 3; neutralize stdin/stderr; enter the held jail; close outside handles;
permanently drop all IDs to experimental exclusive UID/GID 32765 with no groups.
Only PF 3 and regular owner-lock 4 survive exec into `/worker --supervise`, with
exact LANG=C/LC_ALL=C. The single static jail image supplies both supervisor and
collector roles. Production paths compile but are never installed or executed by
the qualification driver; its separately compiled test launcher uses literal
disposable paths. Packaging/identity provisioning remains open.

The internal Go entry takes ownership once, verifies the lock descriptor's
shape and inherited read-only PF profile, unveils only `/worker` for execution,
locks unveil and pledges `stdio proc exec` with unset execpromises. Descriptor
metadata cannot prove that flock was acquired or chroot entered: the root
pre-runtime launcher is a required trusted entry, not an optional wrapper.
Every failed entry must terminate immediately. Host/CGO-disabled profiles refuse
before descriptor operations. No HTTP caller can select native options.

## Fork, completion and cleanup

Base libc performs the fork/exec lifecycle inside CGo. Block signals on the
calling thread around [fork](https://man.openbsd.org/OpenBSD-7.9/fork.2).
The child resets caught handlers before restoring the mask, preserving libc's
reserved [SIGTHR](https://man.openbsd.org/OpenBSD-7.9/sigaction.2), establishes a new
session/group, connects blocking stdout to a private pipe, closes descriptors
from 4 upward (including its owner-lock reference and Go runtime handles), and
executes only `/worker` with the fixed collector role/environment. It calls no Go
code, allocation, locks, stdio or callbacks after fork. Unset execpromises allow
the previously qualified fresh exec transition; chroot persists. The collector
closes PF before pledging stdio and emitting its canonical bounded frame.

Use a monotonic three-second absolute deadline for output and successful direct
exit together, with a 512 KiB output cap plus one overflow-detection byte. EOF
alone cannot establish success. Observe the direct child with
[waitid WNOWAIT](https://man.openbsd.org/OpenBSD-7.9/waitid.2), keeping its PID
waitable until the last SIGKILL. Always kill the owned group, including successful
exit with descendants that closed stdout, then signal the direct child to cover
a pre-setsid stall. Reap it and require group disappearance within one shared
two-second cleanup budget. No further real signal is sent after reaping, avoiding
PID reuse in the signalling phase. A separate six-second Go process watchdog
covers native calls/closure/output. Unresolved cleanup or unexpected lifecycle
errors terminate with exit 70; the process never abandons an executing C call.

Only complete, successful, resolved results can proceed. Close PF and the owner
lock, reduce pledge to stdio, then decode the strict canonical frame. Any closure,
pledge, frame, overflow, timeout or exit error emits no facts. Private fixed exit
codes distinguish generic refusal (71), timeout (72), limit (73), exit (74) and
frame (75); no public wire contract or diagnostics expose worker bytes.

## Limits and next boundary

This qualifies ordinary interruptible stalls and owned groups, not adversarial
containment. The broader pre-pledge collector can create sockets, signal its
same-UID supervisor or escape its process group. Chroot/unveil and a per-UID
NPROC cap do not prevent those operations. Kernel hangs, scheduler failure,
escaped descendants and fatal-watchdog recovery are unqualified. Exclusive UID
provisioning and trusted root/immutable running jail/lock remain required.
Flock release on death does not durably quarantine survivors: do not automatically
replace a failed supervisor after unresolved cleanup. Caller-verified transport,
long-lived scheduling, quarantine/recovery and public rule views require separate
design and evidence. Existing aggregate-helper promises remain unchanged.
