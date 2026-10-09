# ADR 0010: Compose aggregate PF observation through the shared cache

Status: Proposed with implementation candidate. Date: 2026-10-08.
Related: [helper boundary](0005-pf-read-helper.md),
[test design](../milestones/M1/pf-composition-TDD.md).

Attach the existing fixed `pf-status` helper operation explicitly to the single
observation owner. Core remains unprivileged. It does not start a helper, open
`/dev/pf`, install services or acquire privilege. HTTP and CLI only consume cached
facts. The helper continues to provide enabled status and aggregate state count;
rule counters, raw state/rule dumps and all mutation operations remain absent.

`serve --development --pf-helper-socket ABS` opts into the native client. Without
the flag, existing public vectors and the explicit PF 501 response stay unchanged.
An explicitly empty flag is refused. The initial client profile requires CGo
OpenBSD 7.9 AMD64, matching real/effective unprivileged IDs and a positive bounded
primary GID. Unsupported profiles refuse attachment rather than fabricate facts.

Inspect the root-owned 0710 parent, safe root-owned ancestors and root-owned 0660
socket in Core's primary group before each connection. Refuse symlinks and unsafe
ownership. Then verify the connected peer's kernel UID is root before sending
the fixed request. Group permissions alone cannot authorize an impersonated
listener. Root is trusted for fixture startup and socket replacement.

The existing helper binds as root before dropping to a separate worker. The
[OpenBSD Unix socket implementation](https://github.com/openbsd/src/blob/master/sys/kern/uipc_usrreq.c)
records the listener's bind-time credentials for the connecting client; socket
file group changes do not change those credentials. The client therefore checks
root UID, not the later worker UID or Core's socket-access GID. This source is
design guidance; actual peer behavior must pass on the recorded native kernel.
The helper's independent accepted-caller check remains unchanged.

Each request uses Unix seqpacket with a shared three-second context/deadline,
cancellation closes the owned connection, and no retry occurs. Strict bounded
UTF-8 JSON rejects duplicate/unknown fields, alternate versions/types, missing
facts, facts on failures, trailing documents and unknown statuses. Header-only
ancillary space prevents descriptor installation on the qualified OpenBSD kernel;
control data, packet/control truncation and EMSGSIZE are refused. Native repeated
64-right responses must fail without descriptor growth. See OpenBSD's
[receive interface](https://man.openbsd.org/recvmsg.2) and the kernel implementation
above; this is not a portable descriptor-handling claim.

PF facts join the immutable generation, with their own attempt/fact timestamps.
Failures retain prior facts as stale; first failure has null facts. Genuine
successful disabled/zero observations remain representable. Distinguish native
errors, malformed responses, timeouts, unsupported profiles and authority denial.
Connection disappearance does not restart either product process.

The public summary adds `pf` only when configured. The PF endpoint accepts an
optional generation and returns the same section, with canonical decimal-string
state_count. It has no pagination. Existing expiry/authentication protections
apply. `implemented.pf` means this aggregate read transport is configured, not
that collection succeeded or that rule counters/enforcement are qualified.

This remains explicit development composition against the reviewed fixture
helper entry. A packaged privileged helper executable and pre-Go startup
sanitation/service installation are separate decisions. Native no-change evidence
does not substitute for dual-stack forwarding continuity, hardware performance,
Console acceptance or full M1 completion.
