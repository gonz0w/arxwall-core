# Independent native ntpd admission and finite management pressure

Date: 2026-10-15. Status: scoped native qualification; broad issues remain open.
Related: [grouped Test Design](../../testing/M1-ntpd-admission-pressure.md),
[sanitized receipt](ntpd-admission-conformance-2026-10-15.json),
[Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17) and
[Core #43](https://github.com/gonz0w/arxwall-core/issues/43).

## Exact candidates and evidence boundary

Signed/DCO Conformance `ff6c63fc4907a27a03f3709176bff37004f0a032` executes with Core
`211d224c74da5a59ee69a24d17b23df0f2eda845` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199`. All three trees are clean at selection;
all 332 selected inputs match their exact Git blobs and current files. The source
closure is rechecked after native execution. A later evidence-only head changes
no selected code, fixture, harness, regression or pin. The Conformance SSH
signature verifies against the maintainer signing key; upstream merge identities
are recorded separately as source pairs.

Core/CLI compile natively with Go 1.27.1 and CGo. The production reader is base-C
static PIE against authenticated release-pinned private headers. The independent
first-party C requester/kernel/status observers compile natively with base cc;
requester imports no Core headers or Go packages. Console/checker/component
suite are host pure-Go cross-builds executed on the native target, not native
CGo compilation. The profile is the owned isolated OpenBSD 7.9 AMD64 QEMU
11.1.1 TCG guest, four CPUs, 4096 MiB, patches 001–014. Product/runtime authority,
public contract and dependencies are unchanged.

## Admission and pressure results

All 174 independent Test/Fuzz seed groups, four native startup prerequisites,
unprivileged controller refusal and all 14 exact ordered admission/consumer
groups pass. The original nine native reader/API/CLI/full/fragment lifecycle
groups remain mandatory. Independent native status brackets and fixed ntpctl
corroborate the existing real daemon's **unsatisfied** local predicate;
an unsynchronized report is valid unsatisfied evidence, not generic health.

The fixed requester validates actual six IDs and exact groups, native profile,
protected fixed socket metadata and bind-time peer credentials. Root calibration
clears only its own supplementary groups and sets its own descriptor limit to
256. Complete one/125-right send/receive/close socketpair round trips and actual
128-right E2BIG refusals pass; six invalid/authority/extra entry calls fail without
stdout. These are test-fixture controls, not product promise or limit changes.

Before Core starts, 24 wrong-peer connections close with no returned facts:
six each root, wrong UID with primary socket-group traversal, wrong UID with
supplementary traversal and allowed UID with wrong primary GID plus supplementary
traversal. Each sends a valid complete request or proves an explicit early
EPIPE/reset/disconnect with zero/eight bytes inside 500 ms. A connect-only framing
timeout cannot qualify caller denial. Nine authorized malformed/slow requests cover empty, version,
operation, reserved, truncated, extra, duplicate, missing EOF and slow partial.
Every requester proves actual connect/identity and bounded zero-byte closure;
EOF and reset are distinguished, and send failures/timeouts cannot count as
refusal. Original descriptor-slot properties 0–4, sole owned PID, exact six
dropped IDs/groups/pledge/unveil flags, no direct children and the same protected
endpoint are independently checked after each profile/case. This observes five
stable descriptors, not peak or sustained resource qualification.

Both ancillary cases prove complete eight-byte sendmsg with the declared rights
before no-fact closure. Actual outcomes: **1 rights: fail-stop, 125 rights: live-refusal**. Sender success does not
prove pledged receiver acceptance, installed rights or MSG_CTRUNC execution.
A surviving refused reader is explicitly ended through its owned handle. Each
case requires reaping, zero census, retained exact endpoint, refused implicit
restart and explicit same-image dead-endpoint reconciliation/restart. This direct
matrix precedes Core; it makes no per-rights same-Core stale claim.

The running-Core cohort joins eight actual wrong-peer fixtures, sixteen
independently validated pinned GETs and eight single-attempt refresh POSTs inside
its three-second request bound. Actual refresh outcomes: **1 scheduled,
5 coalesced, 2 throttled**. All selected result/scope/count/fact/attempt
intervals remain immutable. Both accepted and typed throttled outcomes occur;
wrong peers return only actual bounded no-fact closure. The prepared goroutine
barrier does not establish simultaneous socket/handler residency or fairness.
After draining and fixed token-refill time, a new readiness collection restores
fresh same-Core predicate/API/CLI/full/fragment parity and helper profile before
all original timeout/stale/kill/interlock/recovery/empty-cache/expiry/cleanup gates.
Only subsequent controller scheduling uses the existing bounded typed refresh
throttle pace; no cohort request, injected fault or native helper operation is
replayed.

## Validation and preservation

Foundation/lint/secrets, 85 Python regressions, CGo/pure-Go tests, OpenBSD
cross-builds, race and all ten bounded fuzz targets pass. Host Go inputs match
the strengthened signed implementation candidate and remain identical at the executed
native candidate; exact mutation counts/durations are in the receipt. Portable
negative controls use a 32-arrival server barrier, changed facts, bad refresh
outcomes, failed peers and cancellation; all participants must join. Additional
controls reject false identities/sends/closures, missing stages, malformed cohort
counts/dispositions and lost image/preservation gates. Short fuzz/finite cohorts
do not establish exhaustive coverage.

The chronological preparation captures and frozen native input map from PR #96
remain enforced. All 26 selected native/consumer images match before/after the
measured window. Config/PF/forwarding state, route topology, passive process
names and ntpd config/drift are unchanged. Bootstrap authentication refusal,
source/image integrity, owned product/listener/endpoint/credential/state/VM cleanup and immutable
base verification pass before receipt publication. Raw native rows, identities,
credentials, diagnostics and snapshot hashes stay private. This profile's earlier
unqualified attempts, if any, are separately retained in the JSON receipt and
cannot become passing evidence. Historical PR #96 retains its own attempt history.

Native request counts and rate-limit accounting for invalid requests remain open.
Continuous/exhaustive confinement and pressure, hostile credential-matching endpoint replacement,
native synchronized/sensor/median states, installed account/service separation/
reboot, browser engines/accessibility/no-JS/theme/motion, sustained CPU/RSS/p95,
physical hardware, combined helper pressure, forwarding under this cohort and full
M1 stay open. Conformance #17/Core #43 and benchmark #18 remain open. No daemon
control, clock/peer/configuration change, public network probe or live lab test.
