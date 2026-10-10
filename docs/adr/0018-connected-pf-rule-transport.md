# ADR 0018: Connected one-shot PF rule transport

Status: Proposed implementation component. Date: 2026-10-10.
Related: [supervision](0017-fixed-rule-worker-supervision.md),
[Test Design](../milestones/M1/pf-transport-TDD.md).

## Scope and authority

Add a connected local transport component around the qualified foreground
supervisor. A trusted root dispatcher supplies one accepted Unix stream in FD 3
to `native/pfrule/transport-launcher.c`, with no arguments. This increment does
not choose a listener path, install an account/service, launch processes from
Core or HTTP, serialize a long-lived dispatcher, or implement recovery. The
experimental caller has real/effective UID/GID 65534; the existing exclusive
collector/supervisor remains UID/GID 32765. These disposable identities are not
production provisioning decisions. A later listener must restrict its namespace
and admission queue, validate its account, and serialize dispatch before PF
startup. It must not use lock release alone to replace unresolved workers.

Before receiving bytes or opening PF, fixed base libc admission verifies
OpenBSD 7.9 AMD64, FD 3's socket/connected/non-listening Unix stream shape and
kernel peer UID/GID 65534 using
[getpeereid](https://man.openbsd.org/getpeereid.3). Root remains a trusted authority;
credentials do not establish executable identity, a namespace or containment of
a compromised root dispatcher. An unprivileged process with the allowed identity
can request this single read. Hard NOFILE 128, CORE 0 and closure of inherited
FDs from 4 upward precede admission. No received descriptor is a PF authority.

## Exact request and complete response

The only private request is the exact byte sequence
`{"version":1,"operation":"pf-rules"}`, followed by write-half EOF. Require both
within one absolute monotonic three-second budget. Receive bounded chunks with
`recvmsg(MSG_DONTWAIT)` and poll against the remaining budget. Alternate versions,
operations, field ordering, duplicate/additive keys, whitespace, trailing bytes,
missing/early EOF and oversized input fail closed. There is no selector or
native path supplied by the caller. Streams support the existing maximum frame
without depending on a seqpacket record limit.

Reject all ancillary data, control/data truncation and receive failures.
Admission receives into space for 128 rights, but never parses, uses or forwards
any. Every admission error immediately terminates this dedicated C entry. Kernel
process teardown closes any installed rights, including partial installation;
this function must never be reused as a recoverable session in a lasting process.
The admission-only native fixture deliberately links without PF/startup symbols
and checks both accepted and refused inputs before those stages.

On acceptance, move the connected socket to stdout and close its original FD.
The shared fixed `launch.c` performs ADR 0016/17 startup. Existing `launcher.c`
retains its no-argument foreground entry through that same implementation. No
startup validation, permanent drop, descriptor ownership, jail, pledge or worker
cleanup policy is weakened. The collector child replaces stdout with its private
pipe and closes outside handles, including its socket and owner-lock references.
Only its parent retains the client reply connection.

The parent sends the canonical frame only after successful collection, resolved
owned-group cleanup, closure of PF/lock and stdio pledge. A failure closes the
connection without facts. This is a private component contract with no status
envelope: empty EOF is a transport failure, never an empty ruleset. A successful
canonical empty ruleset remains a valid explicit result. Partial output, trailing
bytes, missing response EOF and invalid frames cannot acquire facts.

## Connected Go client and limits

`pfruleworker.ReadConnected` takes ownership of one already-connected Unix
stream and closes it on every return. It supports only OpenBSD 7.9 AMD64 CGo and
the matching experimental caller IDs. Verify stream type and root UID/GID peer
before sending any bytes, write the fixed request, then close the write half.
OpenBSD records a listener's bind-time identity; a dropped process holding a
root-bound listener retains that root authority. Tests of a wrong server must
actually bind under the wrong identity.

Read at most 512 KiB to response EOF, with a ten-second client budget covering
admission, the existing six-second supervisor backstop and a margin. Earlier
caller deadlines/cancellation apply; cancellation closes the connection. Reject
ancillary/truncation/EMSGSIZE using header-only control space, whose inability to
install received descriptors requires native qualification on the pinned kernel.
Strict canonical decoding retains exact uint64 counters and existing scope/row
bounds. There are no retries or native executions in this client.

The component inherits ADR 0017's limits: ordinary interruptible stalls and owned
groups, not kernel hangs, escaped descendants, hostile same-UID containment or
fatal-watchdog recovery. Admission is pre-runtime and has a poll deadline, not a
kernel-hang watchdog. A disconnected caller may lose a completed result; no
cached/public facts or durable recovery follow from that event. Listener lifecycle,
queue bounds, serialization, quarantine, restart policy, Core cache/API/CLI and
Console views need their own implementation and evidence. Aggregate-helper
promises and public management contracts remain unchanged.
