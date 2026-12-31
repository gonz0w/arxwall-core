# PF aggregate read helper

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [M1 engineering](../milestones/M1/EDD.md),
[libc binding](0004-openbsd-libc-security-binding.md),
[helper Test Design](../milestones/M1/pf-helper-TDD.md).

## Decision and scope

Isolate the observation that requires PF device access. This increment implements
one private helper operation, `pf-status`, returning enabled status and aggregate
state count via `DIOCGETSTATUS` and the target system's `pf_status` header. It
exposes no raw structures, states, rule/configuration dumps, ioctl selector,
executable, path, arguments, environment or write operation. Labels/counters and
ordinary inventory collectors follow separately. Keep unprivileged OS/interface,
route and daemon reads outside this PF privilege boundary.

The dedicated process starts as root only to open `/dev/pf` read-only with
close-on-exec/no-follow flags and create its socket. Then it removes supplementary
groups and sets real/effective/saved UID and GID to a worker identity distinct
from Core. It verifies the transition and locks unveil to an empty filesystem
view. The fixed in-process pledge policy is `stdio unix recvfd pf`; there are no
exec/proc/inet/path-write promises or subprocesses. Existing descriptors remain
the security-relevant capabilities. Any startup error requires process exit.

Use an OpenBSD Unix seqpacket socket, with one request/response per connection.
Require a root-owned parent with mode 0710 and Core's configured primary GID;
inspect ancestors without following symlinks. Root-owned sticky ancestors support
disposable `/tmp` fixtures. The socket is root-owned, group Core, mode 0660, with
backlog eight. Refuse an existing path; never replace or unlink it automatically.
Socket setup and teardown are operator-owned; no service installation is added.

The helper verifies kernel peer UID for every accepted connection, independently
of filesystem permissions. Effective group access to the socket is insufficient
authorization. The worker UID/GID cannot equal Core's configured UID/GID or zero.
All chosen IDs must fit a positive signed 32-bit value for this initial profile.

## Protocol and resource bounds

Request: `{"version":1,"operation":"pf-status"}`, at most 128 bytes, valid UTF-8.
Reject unknown/duplicate keys, missing fields, alternate versions/types, trailing
documents, unknown operations and truncated packets before native access. Response
is at most 256 bytes, with version, status and PF facts only on `ready`.
Statuses: ready, unauthorized, invalid-request, timeout, permission-denied,
unsupported and native-error. Native failure never produces disabled/zero facts.
This is a private local boundary, not the public M1 HTTP schema.

Only one session/native read runs at a time. A three-second deadline covers an
accepted connection, including admission and reading. A watchdog exits the entire
dedicated process with code 70 if a native read or incoming-descriptor cleanup
exceeds the remaining budget;
never abandon an unbounded native-read goroutine. Core must treat disappearance
as transport failure. Hardware latency and flood behavior remain qualification
work, not availability guarantees inferred from these component limits.

Install a hard 128-descriptor limit and zero core-dump limit before Go starts;
Go initialization cannot raise the soft limit beyond the hard cap. The disposable
C launcher closes inherited descriptors above stderr and passes a fixed clean
environment before exec. Run refuses missing hard limits. This PR supplies an
internal process entry and test launcher, not a packaged production executable
or service. Production entry/packaging must enforce the same pre-Go preparation.

Include recvfd solely to reject and close incoming rights safely; a hostile
descriptor must not cause a pledge abort before validation. Close every delivered
descriptor without reading/using it, reject all ancillary data/truncation, and
terminate on malformed kernel ancillary layout rather than risk leaking an
unidentifiable descriptor. Close failures are fatal after attempting to close all
other delivered rights. The receive buffer covers the hard descriptor budget.

## OpenBSD 8.0 candidate

For the [8.0 aggregate status qualification](../milestones/M1/pf-helper-TDD.md#openbsd-80-aggregate-status),
distinguish a watchdog request to exit from observed termination.
The client must reject late data. The lifecycle owner retains the process
and socket until it verifies termination, even if the client has timed out.
It must never start a replacement or unlink the socket on timeout alone.
Preserve the one-reader limit, the existing privilege boundary and the
operator-owned restart procedure. No bounded kernel wait or reap is promised.
The 8.0 release check applies only to the aggregate helper and its client.
It grants no authority for rule enumeration.

## Native implementation review

Extend the first-party base-libc binding; no external module/runtime library is
added. Compile against native PF headers rather than guessed Go layouts/numeric
ioctls. A mutex protects the owned descriptor against close/reuse. Zero-valued
readers cannot use stdin. Reader inputs and returned data are fixed in code.

The upstream [PF ioctl implementation](https://github.com/openbsd/src/blob/master/sys/net/pf_ioctl.c)
has a read-descriptor gate rejecting mutations; this source is design guidance,
not evidence for a different kernel revision. Qualification records the actual
guest kernel/header hashes and tests DIOCSTOP denial on an O_RDONLY descriptor
in the disposable fixture. The mutation selector exists only in the standalone
test probe, never the helper. Unsupported native releases fail startup.

The pf promise permits more ioctl operations than this API exposes, and a readable
PF descriptor could expose additional native data if the process is compromised.
Permanent privilege drop and the kernel read-descriptor gate are therefore
required alongside protocol validation. Do not claim pledge alone supplies a
read-only PF capability or that this component proves full M1 security.
