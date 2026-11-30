# M1 aggregate PF helper death during an accepted idle session

Status: scoped native qualification passed at the exact candidates in the
[native evidence](../research/M1/pf-held-session-kill-conformance-2026-10-13.md).
Scope: Conformance #81, bounded child of Conformance #17, related Core #43.
Requirements: M1-002/003/005/007/009; FAIL-01, PRIV-01, LIMIT-01,
CONTRACT-01, NOCHANGE-01, RESTART-01 and BUILD-01 in the Core M1 packet;
aggregate helper ADR 0005 and helper Test Design.

The existing aggregate helper serializes accepted sessions with a three-second
deadline. This profile kills the exec.Cmd-owned helper during an independently
observed accepted idle session. It supplies the existing outage/stale/recovery
checks with this fault, while preserving normal SIGTERM final owned shutdown.
Historical receipts retain their original sources and graceful-outage trigger;
they are not silently upgraded to this accepted-session fault.

A fixed owned probe runs only on disposable OpenBSD 7.9 AMD64 with real/effective
UID/GID 32767 and exactly empty supplementary groups. It connects to the owned
seqpacket socket without writing bytes or rights. It emits a fixed connected
acknowledgement, then requires actual zero-data/control server EOF before a
five-second read deadline. EOF permits only native receive-input flags, never
MSG_EOR. Any response bytes, even a no-fact timeout, client timeout/error or extra
record/output fails. Only successful EOF emits the fixed completion acknowledgement.

The root controller owns the probe's process group, six-second context,
two-second WaitDelay, bounded 64-byte mutex-protected output and 128-byte redacted
diagnostics. Acknowledgement requires at most one second. Pending means exactly
the connected acknowledgement and a still-running process; an already-closed
client cannot satisfy it. Normal exit/reaping and exact output are mandatory.

Independent fixed native `fstat -n -p PID` reads bind both known owned PIDs.
The helper must retain every baseline descriptor and exactly one extra normal
descriptor below 128, represented as a connected Unix `seqpak` row. Nonzero
canonical private PCB values must be reciprocal with the owned probe's one
connected seqpacket socket; listening, half-closed, foreign, multiple or displaced
rows fail. This excludes substituting an unrelated periodic Core connection.
Exact headers and the existing bounded descriptor parser remain mandatory.
Optional native socket paths must equal the owned fixture path. Private values
exist only in memory/private diagnostics and never enter published evidence.
The helper's independent full kernel profile and absence of direct children
remain required before each descriptor read.

Discovery polls only establish the accepted-session precondition within 1.5
seconds of starting the probe. Immediately before injection, both complete native
rows and reciprocal identities are rechecked without retry, alongside exact
pending acknowledgement. SIGKILL must occur within two seconds of the monotonic
instant before probe Start, preceding the helper's natural three-second idle
timeout. Discovery never authorizes signalling a discovered PID: only the
independently owned helper process handle is signalled, exactly once for injection.

Require exact SIGKILL exit/reaping within one second and owned probe EOF/normal
exit within another second. A failed reaping bound triggers bounded owned cleanup
and invalidates qualification. The checker adds
`pf-helper-accepted-idle-sigkill-no-fact-eof-and-reaping` before outage retention.
The same Core/credential and ordinary OS facts remain available. A new PF
native-error/stale generation retains exact successful facts/timestamps; original
selected API/CLI/full Console views remain immutable. Explicit owned socket
cleanup/restart must recover independently bracketed native/public facts on the
same Core, separately re-baseline the new helper and verify its complete kernel
profile and read-only CLOEXEC PF capability. No automatic product recovery or
reset endpoint is introduced.

Owned native transport regressions independently verify probe silence and require
no-fact EOF. Ready facts, timeout frames and withheld EOF fail. Portable regressions
reject foreign/nonreciprocal/zero pointers, half-closed/stream/special descriptors,
missing/displaced/duplicate baseline slots, multiple peers, premature completion
and poisoned/unbounded acknowledgements. Fuzzing covers the new peer parser.

The strict seventeen-check kind is
`independent-pf-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
All sixteen prior PF behavioral gates remain required. Partial or relabelled
historical receipts cannot qualify the current profile.

Run `make check lint test secrets go-check go-race go-fuzz`, freeze all three clean
signed source closures and run `make native-read`. Require all native component
Test/Fuzz seed groups, nineteen ordinary and seventeen PF checks, existing kernel/
counter oracle preflight/refusals, checker/controller authority refusals,
observation/config preservation, bootstrap rejection, owned process/listener
cleanup, VM teardown, base integrity and unchanged selected inputs. Publish
sanitized candidate-specific evidence after teardown, preserving failed attempts.

This kills the helper with an accepted idle session before any request is sent.
Active PF ioctl and rule Go-worker interruption remain separate.
Dual-stack forwarding, installed-service recovery, arbitrary orphan discovery,
exhaustive confinement, sustained stress/resource budgets, physical hardware,
browser/accessibility and full M1 remain separate. Product policy/configuration,
runtime dependencies and installed services remain unchanged. Only the owned
disposable guest is used; no live gateway/NAS/compute work. Conformance #17 and
Core #43 retain their broader unchecked criteria.

Format guidance: [OpenBSD fstat source](https://github.com/openbsd/src/blob/master/usr.bin/fstat/fstat.c).
The actual recorded guest executable and kernel/header inputs establish this
candidate's native interpretation and behavior.
