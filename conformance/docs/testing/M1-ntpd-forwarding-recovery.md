# Independent ntpd reader failures during dual-stack forwarding

Date: 2026-10-16. Implementation candidate under existing Conformance #16 and
Core #43; one consolidated deliverable, no per-vector child. Trace M1-002/003/
005/007/008/009, FAIL-01, PRIV-01, CONTRACT-01, NOCHANGE-01, RESTART-01,
BUILD-01 and reviewed Core ADR 0024 / selected NTP-08/09/10/11 cases.
Native evidence must separately name its executed signed candidates.

`make native-forwarding-ntpd` runs the existing three-owned-guest OpenBSD 7.9
AMD64 topology: gateway four CPUs/4096 MiB, peers two CPUs/1024 MiB each,
QEMU 11.1.1 TCG, separate restricted loopback SSH management and two private
UNIX-stream data links. No external data network, host bridge/tap, mounts,
installed service, real clock/peer change or live lab system is involved.
Pre-existing unmanaged fixture rules, fixed neighbours, peer negative controls
and an independent read-only main-ruleset version observer remain mandatory.

The gateway compiles actual native CGo Core/CLI and release-pinned static base-C
reader plus independent C requester/kernel/status observers. Console and
Conformance/component binaries are pure-Go host cross-builds executed natively.
Root is solely an owned fixture supervisor; Core/CLI/Console run at 65534 with
no groups, reader permanently drops all six IDs to 32764 with no groups. Shared
development identities do not qualify packaged account/service separation.
No product operation, native target, PID or arbitrary command is accepted.

The complete [fourteen-group ntpd composition](M1-ntpd-admission-pressure.md)
runs unchanged in scope, including its independent admission preflight/matrix,
actually sent rights, immutable reads and finite mixed cohort. Three fixed
stdio checkpoints insert traffic into this same execution:

| Checkpoint | Actual mandatory boundary |
|---|---|
| Ready, await `kill` | All admission/rights/recovery/cohort groups and real predicate/API/CLI/full/fragment Console parity passed. Host starts both established streams and captures native baselines/version before releasing the fault. |
| Killed, await `restart` | Owned reader SIGSTOP causes honest timeout/stale facts; SIGCONT restores fresh same-Core evidence. Independently witness the live dropped reader/profile immediately before SIGKILL on its owned handle; verify exact signal-9 exit and reap, zero census, retained endpoint refusal and exact stale/native-error facts across same-Core API/CLI/full/fragment Console. |
| Recovered, await `stop` | Only after 32 new connections per family during the outage, reconcile exact owned dead socket and restart the same reader image. Same Core/credentials regain fresh independently checked predicate and consumer parity. Host requires both established streams still active, then 32 recovery connections per family. |
| Stopped, complete receipt | Both original streams finish 1800 exact echoes. A new ready selected generation is proved immediately before Core restart, avoiding pre-expired selections after the long traffic wait. Original empty-cache/old-generation expiry/restoration gates and all owned product/endpoint/state cleanup pass. Final frame embeds the actual complete fourteen-group receipt. |

The fixed checkpoint order is ready/killed/recovered/stopped and commands are
kill/restart/stop; skipped/repeated/oversized/EOF/canceled or broken channels fail.
Only complete acknowledged boundaries can mark the fault executed. The original
seven-minute composition bound includes traffic waits; requests/helper deadlines
are unchanged and injected faults are never retried. Refresh scheduling retains
its existing bounded typed throttle pace. A failed run remains unqualified.

Each established stream has one first-echo acknowledgement, 1800 exchanges over
180–240 seconds and a three-second maximum echo bound. Both must remain active
before and after each outage burst and recovery. All four 32-connection bursts
and the original denials/forwarding-off/recovery controls must pass. Finite
snapshots/echo windows do not establish uninterrupted sub-echo latency, fairness,
continuous actor census, sustained availability or appliance throughput.

Qualification requires the exact ordered host events, four checkpoint frames,
all current independent Test/Fuzz seed groups, four native startup prerequisites,
standalone and forwarding-controller unprivileged refusals, complete original
consumer receipt, independent daemon/utility brackets and all selected source/
image pins. The 26 selected native/consumer inputs are frozen after native preparation and
rehashed after execution; chronological /bsd preparation evidence is retained.
All selected files match exact clean three-repository Git candidates.

The traffic runner keeps all 21 per-guest native preservation comparisons and
PF version continuity. This profile replaces `rcctl ls started` with hashes of
base service configuration; it never evaluates rc.d or rcctl. Additionally, the
gateway's original six native snapshots compare configuration, PF, forwarding,
route topology, complete host-canonicalized passive process-name set and ntpd
config/drift before/after the declared foreground fixture lifetime. Raw rows and
private snapshot hashes/credentials stay ignored. All three bootstrap keys must
be rejected, owned server/VM/SSH listeners disposed and immutable base verified.

Portable negative controls reject missing assertions/stages/components/images,
wrong provenance, absent family flows, ended streams, changed PF/native snapshots
and false counts/types. Host foundation, Python, Go CGo/pure-Go, race, ten bounded
mutation fuzz targets and OpenBSD cross-builds remain separate from native seed
execution. Browser engines, installed services/reboot, other predicates, hardware
CPU/RSS/p95, continuous/exhaustive denial pressure, normal PF collector/ioctl
interruption, NAT/VPN and full M1 stay open. Historical receipts retain their own
candidates and scope; this does not requalify all prior management faults.

## Executed scoped evidence

The [native receipt](../research/M1/ntpd-forwarding-conformance-2026-10-16.md)
records the exact signed candidates and all passing groups/checkpoints, both
1800-echo streams, 128 fresh outage/recovery connections and every preservation/
authority/teardown/base gate. The first candidate was interrupted during boot
before consumer/fault execution; its unqualified outcome and cleanup are retained.
Broad acceptance criteria and historical candidate boundaries remain unchanged.
