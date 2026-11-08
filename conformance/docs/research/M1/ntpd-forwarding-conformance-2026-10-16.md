# Native ntpd failures and dual-stack forwarding

Date: 2026-10-16. Status: scoped native qualification; broad M1 stays open.
Related [Test Design](../../testing/M1-ntpd-forwarding-recovery.md),
[sanitized receipt](ntpd-forwarding-conformance-2026-10-16.json),
[Conformance #16](https://github.com/gonz0w/arxwall-conformance/issues/16) and
[Core #43](https://github.com/gonz0w/arxwall-core/issues/43).

## Executed candidates and result

Signed/DCO Conformance `30e83aad9344e21be908e27267acf635387b5e3e`, Core
`211d224c74da5a59ee69a24d17b23df0f2eda845` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199` are the exact clean selected candidates.
All 344 source inputs match their Git blobs and current workspace files,
including fixture/controller/harness/regressions/tool pins. The signed evidence
follow-up changes no selected source. Historical receipts retain their executed
candidates; merge heads do not become new executions.

All 176 independent native Test/Fuzz seed groups, four native startup
prerequisites, both standalone/forwarding unprivileged controller refusals,
four ordered traffic checkpoints and all fourteen original admission/consumer
groups pass in the same execution. The independent native status/utility bracket
corroborates the real daemon's **unsatisfied** local predicate. Native
synchronized/sensor/median states were not manufactured. Missing/stale facts
remain honest evidence; no generic service-health verdict is inferred.

The owned OpenBSD 7.9 AMD64 gateway uses four CPUs/4096 MiB; independent peers
use two CPUs/1024 MiB each, with QEMU 11.1.1 TCG on the recorded host. Two private
UNIX-stream data links and independent restricted loopback SSH management have
no external data network, bridge/tap or host mounts. Core/CLI compile natively
with Go 1.27.1 CGo. Static base-C reader and independent C request/kernel/status
observers compile natively against pinned authenticated headers. Pure-Go
Console/checker/components cross-build on the host and execute natively; this
is not native CGo compilation of those binaries. Root owns fixtures only;
Core/CLI/Console use 65534/no groups, reader permanently drops to 32764/no groups.
Packaged identity/service separation remains open.

## Fault and traffic boundary

Admission, actual rights and mixed management cohort precede stream startup;
this receipt makes no forwarding claim for those pre-stream groups. They retain
24 serial wrong-peer valid requests, nine malformed/slow closures, native actual
one/125-right round trips and 128-right E2BIG controls, complete one/125-right
sends with actual outcomes **1: fail-stop, 125: live-refusal**, exact descriptor/profile/interlock
checks and explicit recovery. Sender success does not prove receiver acceptance
or MSG_CTRUNC execution. The joined cohort records **1 scheduled,
5 coalesced and 2 throttled** refreshes, sixteen
immutable pinned reads and eight actual wrong peers.

After ready parity, both IPv4/IPv6 established streams acknowledge their first
echo; the host captures all native baselines and PF version before releasing
the fixed fault. Actual owned SIGSTOP yields same-Core timeout/stale facts;
SIGCONT restores fresh predicate/API/CLI/full/fragment parity. Immediately before
SIGKILL, independent kernel/socket/descriptor/census checks witness the same live
dropped reader. The owned handle's exact signal-9 exit is reaped; zero reader
census, same-Core stale/native-error facts/times and retained endpoint restart
refusal pass before the killed acknowledgement. Discovered PIDs are never
signal authority, and an already dead reader cannot qualify fault injection.

During that acknowledged outage, **32 fresh connections per family** succeed,
with both original streams still active before/after each burst. Only then does
the host release exact owned dead-endpoint reconciliation and same-image reader
restart. The same Core/credentials recover fresh API/CLI/full/fragment parity.
Both original streams are still active for **32 recovery connections per family**,
and each completes **1800 exact echoes** inside its 180–240 second window and
three-second maximum echo bound. Exact actual elapsed/max-echo values, all 128
fresh outage/recovery connections and every original local-denial/PF/forwarding-
off/recovery control are in the receipt. These finite windows are not a
continuous availability, fairness, hardware latency or throughput verdict.

Only after both original streams complete does the host release stop. A new
ready generation is selected and proved immediately before Core restart so the
expiry check cannot pass on an already evicted generation after the long wait.
The original Core empty-cache/unknown/native-error, API/CLI/full/fragment expiry,
restored native predicate and all owned product/endpoint/state cleanup gates
then pass. Those post-stream Core restart cases do not requalify Core restart
during forwarding. Fixed stdio checkpoints accept only kill/restart/stop in order;
product operations, helper targets, PIDs and arbitrary commands are unavailable.
The original seven-minute composition bound includes waits; no product timeout
or privilege boundary is relaxed and no injected fault is replayed.

## Preservation, validation and limits

All 21 traffic snapshot comparisons and exact main-ruleset PF version continuity
pass. The version observer proves stable reads and distinguishes an identical-
rules reload before measurement. This profile hashes base service configuration
instead of evaluating rcctl/rc.d. Six additional gateway snapshots before/after
the declared foreground fixture lifetime preserve configuration, PF, forwarding,
route topology, passive host-canonicalized process names and ntpd config/drift.
All 26 selected native/consumer inputs match their frozen map after execution;
chronological preparation /bsd differences, if observed, are recorded separately.
Every bootstrap key is rejected, the owned peer server/products/three VMs/SSH
listeners are disposed, and immutable base verification passes. Public evidence
contains allowlisted results/source/tool/image hashes and counts, not raw native
rows, credentials, private snapshot hashes or failure diagnostics.

Host foundation/lint/secrets, **90 Python regressions**, Go CGo/pure-Go tests,
OpenBSD cross-builds, race and all ten bounded mutation fuzz targets pass. Go
sources are identical to the full host-gate candidate `04810a9b45b806d94c63abdf26b6e34dce5fd325`; the nested
report initialization correction and its regression passed the later foundation
suite. Isolated-checkout CI initially failed because the forwarding module eagerly
imported the sibling Core tooling; the final candidate loads it only at explicit
native entry and adds a child-interpreter regression without product siblings.
The earlier native pass remains attached to its candidate, with the failed CI
run retained separately. This final corrected harness is freshly qualified.
Native fuzz executes seed corpora only. Negative controls reject missing
stages/assertions/components/images, false counts/types, lost snapshots/authority,
ended streams and absent family flows. The first candidate was canceled during
boot after source review found the missing nested probes map. No admission,
consumer or fault stage executed; its unqualified outcome, all-three-VM teardown,
closed listeners and immutable base/source verification are retained separately.

Continuous/exhaustive pressure/confinement, native request counts/rate-limit
accounting, normal PF collector/ioctl interruption, combined helper failures,
other service predicates, installed accounts/services/reboot, browser engines/
accessibility/no-JS/theme/motion, sustained CPU/RSS/p95/physical AMD64 budgets,
NAT/VPN and full M1 remain open. Conformance #16/Core #43 stay open. No live
fiber gateway, NAS or compute service was used or changed.
