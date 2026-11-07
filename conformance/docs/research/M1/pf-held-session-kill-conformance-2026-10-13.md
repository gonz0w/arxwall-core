# Aggregate PF accepted-idle-session helper death qualification

Date: 2026-10-13. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `2e10048c13055cad20549ef1421ec4ea376b26f3` |

The [sanitized receipt](pf-held-session-kill-conformance-2026-10-13.json) binds
actual execution to 291 frozen source files: Core 134,
Console 38 and Conformance 119. Core/Console
merge signatures and Conformance SSH signature/author DCO were verified. Selected
blobs matched committed source before and after execution; the evidence follow-up
changes documentation only. Credentials, PIDs, private paths, raw process/socket
rows and native pointers are excluded. Startup paths are normalized.

All 127 native independent Test/Fuzz seed groups,
nineteen ordinary and seventeen aggregate PF checks passed. Host foundation,
Go/race and seven bounded fuzz targets passed (60 Python tests); Go/race/fuzz
were rerun after adding the final post-signal monotonic budget check. OpenBSD
test cross-compilation passed. Native fuzz executes seed corpora; Core startup
suites compile only. Historical receipts retain their original sources/scope.
Relabelled or partial sixteen-check receipts cannot qualify this profile.

Actual Core/CLI/helper CGo compilation used OpenBSD 7.9 AMD64, pinned Go 1.27.1
and base cc. Pure-Go Console/checker/component executables actually ran on that
kernel. QEMU TCG on the ARM64 host used four CPUs and 4096 MiB without host
mounts. Only the owned disposable guest was exercised. No live gateway/NAS/
compute or installed service was touched; product policy/configuration/socket
modes and runtime dependencies remain unchanged.

The actual owned probe verified real/effective UID/GID 32767 and empty groups,
connected without bytes/rights and emitted only fixed bounded acknowledgements.
Native fstat observed every helper baseline descriptor plus exactly one connected
Unix seqpacket descriptor. Its nonzero private PCB values were reciprocal with
the one connected socket of the owned probe. Full kernel-reported helper saved/
real/effective IDs 32766, zero groups, exact stdio/unix/recvfd/pf pledge, active
locked unveil and absence of direct children remained required. The same complete
peer rows and a still-pending client were rechecked immediately before injection.
Neither an unrelated Core connection nor premature client closure could qualify.

Only the independently owned helper process handle received injected SIGKILL.
Monotonic checks before and after the signal required completion within two
seconds of the instant before probe Start, excluding natural three-second idle
expiration. Exact helper SIGKILL exit/reaping passed within one second. The owned
probe observed actual zero-data/control server EOF and exited/reaped normally
within another second, with exact acknowledgements and no diagnostics. A ready
or timeout frame, client deadline, extra output or failed owned reaping invalidates
the gate. Discovery never supplies authority to signal an unrelated PID, and no
injected lifecycle assertion was retried. Owned failure cleanup is bounded.

The same Core/credential remained available with usable native OS facts. PF
native-error/stale publication retained exact successful facts/timestamps and
pinned API/CLI/full Console views. Explicit owned socket cleanup/restart recovered
independently bracketed native/public PF facts without restarting Core. The new
helper was separately re-baselined and checked for its complete kernel profile
and read-only CLOEXEC /dev/pf capability. Normal SIGTERM final shutdown remained
mandatory. This accepted-session SIGKILL supplies the existing outage/stale/
recovery gates; it does not requalify historical graceful-outage triggers at new
candidates.

Portable regressions rejected foreign/nonreciprocal/zero peers, half-closed or
stream descriptors, multiple/displaced/duplicate baseline slots, already-closed
probes and poisoned/unbounded acknowledgements. Actual native transport substitutes
confirmed client silence and passed no-fact EOF, while ready facts, timeout
frames and withheld EOF failed. All sixteen prior PF behavioral gates, nineteen
ordinary checks, kernel/counter oracle preflight/refusals and checker/controller
authority refusals remained required. Config/rules/forwarding flags/enabled
services/route topology were unchanged; SSH can change counters. Bootstrap
rejection, owned process/listener cleanup, VM teardown, base-image integrity and
unchanged selected inputs passed. Actual executable/oracle/tool/header hashes
are retained.

This interrupts an accepted idle session before any request is sent, not an active PF ioctl or rule Go worker.
Dual-stack forwarding, installed-service recovery, arbitrary orphan discovery,
exhaustive confinement, sustained flood/slow-client/resource/RSS/CPU/p95 budgets,
hardware and real browser/accessibility remain separate. Conformance #17,
Core #43 and full M1 retain broader unchecked criteria. Conformance #81 owns this
scope; see its [Test Design](../../testing/M1-pf-held-session-kill.md).
