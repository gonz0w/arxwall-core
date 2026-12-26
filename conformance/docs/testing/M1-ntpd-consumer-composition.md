# Independent native ntpd consumer composition

Date: 2026-10-15. Implementation candidate for Conformance #95, under Core #42
and Conformance #2. Follows merged Core PR #84, Console PR #32 and Conformance
PR #94. Reviewed service checks v1, ADR 0024 and ntpd Test Design apply.
M1-002/003/004/005/007/009, HLTH-001–007 and selected NTP-05/08/09/10/11/12
consumer composition cases are traced here; full rows remain open.

`make native-ntpd-consumers` uses the pinned owned OpenBSD 7.9 AMD64 VM.
The production static base-C reader, independent C kernel/profile observer,
release-pinned independent native status decoder, fixed ntpctl capture, CGo
Core/CLI and their startup prerequisites compile inside the guest. Console and
the independent Conformance controller/component suite use pinned pure-Go host
cross-builds executed there. Those cross-builds do not establish native CGo
Console/Conformance compilation. No Core or Console packages/DTOs are imported.
Native assertions reuse only the independently compiled C observers and reviewed
bootstrap/build/snapshot infrastructure, not Core's Go composition assertions.

The root controller is an owned disposable fixture supervisor. It starts only the
fixed production reader, which permanently drops itself before admitting reads.
An independent kernel census verifies the exact owned PID at six IDs 32764,
zero groups, stdio/unix pledge and active locked unveil; it does not independently
prove the contents of the unveil rules. Core, CLI and Console are started at
65534 with empty supplementary groups. This shared development identity is not
installed-service/account separation qualification. Credentials are independently
generated, private and disposed. Literal loopback management addresses come only
from the owned products. No external endpoint/token, shell, helper selector,
native target, daemon lifecycle or configurable operation is accepted.

| Mandatory group | Independent observable outcome |
|---|---|
| Real reader/profile/public consumers | Existing real daemon result agrees with independent native status brackets and fixed ntpctl; valid ready API/CLI and full/fragment Console preserve exact predicate, scope and associated intervals; passive service health/enablement remain unknown; wrong/missing/browser credentials and target selector refused |
| Concurrent immutable reads | Eight readers, eight authenticated reads each, retain the exact selected generation, descriptor, result, count and original intervals; every envelope independently validated |
| Owned pause | SIGSTOP only the owned helper after an idle successful collection; a new attempt times out and retains original stale facts across all consumers; the prior selected success retains its own original attempt/fact intervals |
| Resume | SIGCONT the same owned reader; allow the abandoned deadline to elapse; a new shared collection is ready with a later successful interval and same predicate |
| Kill/interlock | Kill/reap the owned reader; subsequent collection retains original stale facts with native-error; starting the same fixed image against the retained endpoint refuses without replacement/helper survivors |
| Explicit restart | Only after zero helper census, reconcile exact socket device/inode/owner/group/mode/link and unlink that owned dead endpoint; same fixed reader and same Core recover new successful facts |
| Core restart/empty cache | Stop/reap Core, verify Console outage, kill/reap helper; restart Core on its owned address with retained dead socket; missing/native-error/unknown has no carried-over facts; API/CLI/full/fragment reject the old generation with 410 and Console clears facts |
| Restoration | Explicitly reconcile/restart the helper; the same restarted Core obtains later fresh evidence with the original independently corroborated predicate |
| Cleanup | Products exit/reap, management listeners rebind, zero UID-32764 census, exact dead endpoint reconciled, generated credentials/state removed |

The independent map-based contract and HTML oracles validate known fields,
collection status and original intervals. No successful transport turns unknown
or stale evidence into health. Timestamp labels and values must be associated.
Read-time as_of/aging may advance independently; immutable evidence must agree.
Negative controls reject changed facts, rewritten stale timestamps, old recovery
intervals, unchanged generations, retained IDs/groups and extra/unknown promises.
Bounded fuzz exercises untrusted temporal evidence and kernel profile shapes.

Every independent Test/Fuzz seed group, all four native startup prerequisites,
unprivileged controller refusal, the original ordered nine-stage lifecycle, 64 pinned
reads, native bracket agreement and selected source/native image integrity are
mandatory. Receipt negative controls reject missing/duplicate/reordered stages,
portable profiles, boolean counts/exits, false agreement and absent preservation
snapshots. Native ntpd configuration/drift, config/PF/forwarding, route topology
and host-canonicalized passive process-name census must remain unchanged.
Bootstrap-key refusal, owned VM teardown and immutable base verification are
required. Preparation-only SSH allowance is 15 seconds without retry; product
and probe deadlines retain their declared bounds.

No daemon enablement, peer/time/configuration change, public NTP/DNS/HTTPS or live
lab is used to manufacture synchronized state. A complete unsynchronized report
is valid unsatisfied evidence. Native synchronized/sensor/median states remain
unexecuted unless already present and independently corroborated. HTML tests do
not execute a browser engine. Installed identities/startup/reboot, browser theme/
no-JS/keyboard/accessibility/motion matrix, sustained resources/hardware latency,
current-candidate dual-stack forwarding, other predicates and full M1 remain open.
Historical component/consumer/forwarding profiles keep their original source and
scope; this new profile does not replace or silently weaken their gates.

The [native receipt](../research/M1/ntpd-consumer-composition-2026-10-15.md)
records all nine composition groups, 170 independent component groups and four
startup prerequisites at the signed executed candidate. The first attempt passed
behavior but failed final image integrity and remains unqualified. The corrected
harness preserves chronological preparation captures, freezes/verifies 25 native
inputs before the measured window and verifies that same map afterward. The fresh
rerun records the preparation-epoch /bsd change separately from unchanged measured
inputs; no product deadline, native privilege or preservation gate was relaxed.

## Current admission extension

The current command additionally requires the five groups in
[ntpd admission and finite pressure](M1-ntpd-admission-pressure.md), producing a
distinct exact fourteen-stage receipt. The nine-group receipt above retains its
original candidate and scope. The [admission receipt](../research/M1/ntpd-admission-conformance-2026-10-15.md)
records the strengthened candidate, all 174 component groups and all fourteen
admission/consumer groups; it does not close the broader acceptance gaps.

## Separate guest-only synchronized profile

For Core #42, Cam authorized a disposable guest loopback reference and
guest ntpd restart before observation on 2026-12-26. Run
`make native-spike-build` in Core and `make -C conformance native-ntpd-synchronized`.
The ordinary passive target retains its original daemon and peer policy.

Only in the isolated 7.9 amd64 snapshot, stage a single guest loopback
peer and replace the running guest ntpd with the same base executable
using a private configuration. The fixture binds 127.0.0.1 UDP port 123,
drops groups and all IDs to 32763, then answers at most 256 fixed NTPv4
client requests over at most 40 minutes. It uses guest time as a synthetic
stratum-one reference. No external peer or host clock is involved.
The entire snapshot is discarded on success or failure.

Allow 15 minutes from startup for synchronization, including preparation.
Require one valid peer and stratum two before baseline and after checks,
unchanged fixture, daemon and configuration hashes, a satisfied native
bracket, and all ordinary independent consumer and teardown gates.
The result qualifies a daemon-reported predicate only. It cannot establish
independent accuracy, sensor or constraint median coverage, other daemons'
health, installed reader identity, boot recovery or full M1 acceptance.
