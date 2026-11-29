# Independent aggregate PF slow-client recovery qualification

Date: 2026-10-13. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `8ecb5a9805e658dd706781e8f3077d4af425ae69` |

The [sanitized receipt](pf-slow-client-conformance-2026-10-13.json) binds actual
execution to 288 frozen source files: Core 134,
Console 38 and Conformance 116. Core/Console
merge signatures and Conformance SSH signature/author DCO were verified. Selected
blobs matched committed source before and after qualification. The evidence
follow-up changes documentation only. No credentials, private paths, PIDs, raw
process/descriptor rows or inventories are published; startup paths are normalized.

All 124 native independent Test/Fuzz seed groups,
nineteen ordinary and sixteen aggregate PF checks passed. Host foundation, Go
build/test/race and seven bounded fuzz targets passed (60 Python tests). The
OpenBSD component test executable cross-compiled before freezing the native
candidate. Native fuzz executes seed corpora; Core startup suites compile only.
Historical receipts retain their original candidates and scope. Relabelled or
partial fifteen-check receipts cannot qualify the strict current profile.

Actual Core/CLI/helper compilation used CGo on OpenBSD 7.9 AMD64 with Go 1.27.1
and base cc. Verified pure-Go Console/checker/component executables actually ran
on that kernel. QEMU TCG on the ARM64 host used four CPUs and 4096 MiB without
host mounts. Only the owned disposable guest was exercised. No live gateway,
NAS, compute host or installed service was touched. Product policy, configuration,
socket modes and runtime dependencies remain unchanged.

The fixed authorized probe verified real/effective UID/GID 32767 and exactly
empty supplementary groups. Two live Unix seqpacket handles were opened in one
shared one-second setup bound and both were retained before any write. The first
client sent no bytes or rights. The second wrote exactly one complete fixed
pf-status record without ancillary data. Both exchanges shared one five-second
budget beginning before the first dial. Both results drained before either
client handle closed; client closure therefore could not supply successful EOF.
The outer owned process had an eight-second context, separate process group,
bounded redacted output and two-second WaitDelay; failed cleanup invalidated the
gate. Existing peer/malformed/concurrent probe budgets were unchanged.

Idle closure had to occur after at least two seconds, with no facts and actual
server EOF before the shared deadline. A canonical no-fact version-one timeout
frame was permitted only if followed by actual server EOF in that same budget.
The healthy client required a canonical bounded ready response with exactly
enabled bool and uint64 state count, followed by server EOF before the same
deadline. Ancillary, truncation, unknown flags, early EOF, client timeout/error,
extra/substituted/duplicate frames or withheld closure failed without retry.
Native EOF permitted only the established receive-input flags, never MSG_EOR.
Counts can vary between live reads; the independent native/public fact bracket
remained separately mandatory. Fixed bounds and successful completion are
recorded rather than precise per-request timings or private frames.

Four rounds exercised the actual product helper. Every round was followed by an
authorized healthy read and exact native fstat descriptor-slot restoration within
two seconds, on the same owned childless helper. Its six real/effective/saved IDs
32766, zero groups, exact stdio/unix/recvfd/pf pledge and active locked unveil were
independently observed before every snapshot. The retained read-only CLOEXEC
/dev/pf character-device capability survived all pressure at the same baseline
slot. Original pinned API/CLI/full Console PF facts remained unchanged with
honest read-time freshness; no helper restart occurred during these rounds.

The native owned transport oracle required both actual connections and the healthy
packet before any reply, excluding sequential idle-then-read implementations. A
short server-side read deadline independently confirmed idle-client silence.
Delayed canonical EOF and canonical timeout-plus-EOF passed. Early idle EOF,
timeout with false facts, withheld idle EOF and withheld healthy EOF failed as
expected. Server deadlines and completion checks bounded the owned substitutes.
These substitutes qualify the oracle; actual helper composition remained a
separate mandatory gate.

All fifteen prior PF checks remained mandatory: missing-helper views, caller and
request refusal, native/public parity, wrong-UID primary/supplementary access,
48 malformed denials, eight mixed concurrent cohorts (64 exchanges), successful
selection aging, sixteen 64-FD messages, idle deadline, full kernel sandbox and
read-only capability, outage retention, same-Core recovery, restart expiry and
owned shutdown. Explicit recovery independently re-baselined the new helper.
Kernel-oracle root-self preflight, four authority/argument refusals and the owned
same-identity base-process negative control remained required. Ordinary native
route/counter/API/CLI/full Console, counter-oracle preflight/refusals and checker/
controller authority refusals passed. Configuration, rules, forwarding flags,
enabled services and route topology remained unchanged; SSH can change counters.
Bootstrap rejection, owned process/listener cleanup, VM teardown, base-image
integrity and unchanged selected source inputs passed. Actual executable, native
oracle/tool/header hashes are retained.

This qualifies finite two-client recovery under the existing serialized
three-second accepted-session policy. It does not promise immediate service while
an idle session holds admission, instrument kernel backlog/peak resource use,
prove sustained slow-client/flood/RSS/CPU/p95 budgets, interrupt active workers,
enumerate exact unveil paths or prove exhaustive syscall/ioctl, inherited-FD,
hard-limit or packaged-service confinement. Forwarding/history-fault profiles,
hardware and real browser/accessibility remain separate. Conformance #17,
Core #43 and full M1 retain their broader unchecked criteria. Conformance #79
owns this scope; see its [Test Design](../../testing/M1-pf-slow-client.md).
