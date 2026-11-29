# Native zero counters and interface recreation Test Design

Date: 2026-10-12. Status: Implementation candidate for Conformance #61.
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01, BUILD-01; parent #15 remains open.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[preceding eighteen-check profile](M1-native-history-mtu.md),
[OpenBSD lo](https://man.openbsd.org/OpenBSD-7.9/lo.4),
[OpenBSD interface ioctls](https://man.openbsd.org/OpenBSD-7.9/netintro.4).

## Fixed disposable authority

Original native base C controller requires real/effective root, OpenBSD 7.9 AMD64,
and exactly one fixed preflight/create/destroy/cleanup action. Only lo1 can be
created/destroyed through SIOCIFCREATE/SIOCIFDESTROY. Preflight admits absent lo1
and absent ownership marker only. A root-owned mode-0600 regular, single-link,
no-follow marker records the created native index. Destruction requires that
marker and the matching native index; a pre-existing or unowned interface is
refused. Cleanup is idempotent only for absent interface and absent marker, or
removes an owned interface/marker. Never assign addresses, bring the interface
up, send traffic or change physical interfaces, routes, PF, clocks or services.
The controller is test-only; products and native oracle remain UID/GID 32767.

Verify source hash before native static compilation with warnings as errors;
require read-only preflight and wrong-user/unknown/extra-argument refusals before
long product builds. Include the image in executable preservation hashes. Run
only on the owned disposable QEMU guest; live lab systems are excluded.

## Publication and independent sources

Extend the fresh-context suite after initial identity recovery. Before creation,
lo1 and a never-observed selector return 404. Require public collection idle at
an exact selected predecessor and stop only the owned Core after observing its
expected UID/GID and stopped/childless state. A racing collection fails. Apply
fixed creation while stopped, read the lower original unprivileged getifaddrs
oracle, resume the same Core inside the bracket and select predecessor + one.
The complete public counter set, read interval and totals must fit the lower/
upper native reads with matching index/MTU. The first lo1 history point is exactly
that generation, baseline with real string-zero totals and explicit null delta.
No earlier sample is fabricated. Native index/MTU agree with public history and
inventory; no address or traffic is added to make a synthetic zero.

Bracket a subsequent fresh publication. Every appended point preserves the full
prefix and adjacent generations; totals remain zero, identities unchanged, exact
elapsed nanoseconds and zero deltas establish continuous zero, not unavailable.
Compare each selected API history with actual CLI and compiled Console full and
HTMX fragment table/source links/SVG. Intermediate appended points get public
counter source and view comparisons; brackets cover selected publications.

Destroy the owned lo1 using the same idle-stop/mutate/lower-read/resume procedure.
Exactly the first next publication shows ready interface/counter sections, lo1
absent from complete native and public source sets, interface-missing continuity
and null identity/totals/delta. The complete earlier history remains unchanged.
Repeated absence remains a gap with null facts and no slope. The observed name
still returns 200 while its earlier pre-creation selected generation stays 404.

Recreate through the same exact procedure. The first point is baseline/null delta
with genuine zero totals regardless of whether the kernel reuses its index.
Observe subsequent adjacent continuous zero source pairs without bridging the
absence. An observed absence supports this recovery claim; native index/MTU do
not prove interface object lifetime or detect unobserved destroy/recreate.
Pinned created, missing and recreated views remain unchanged.

## Exact existing counter recovery

The first candidate failed in the preceding counter-recovery check before any
recreation runtime check. Source review identified a race: restoring permission
before an unchanged-state fresh read permits a periodic recovery baseline to be
drained, leaving a continuous point where a first baseline is required. Keep
unchanged-state fresh reads as before, but require an idle failed predecessor,
stop the owned Core and restore only the fixed copied netstat permission/mode
inside the lower native bracket before resuming. Select exactly predecessor + one
with the complete failed prefix, ready identity/totals, baseline and null delta.
Use this for both initial counter recovery and later retained-failure recovery;
never skip the baseline or relax counter interval guards. A wire regression
rejects later continuous points, changed prefixes, invented slopes and missing
source/identity facts. Record failed candidate and its passed cleanup separately.

## Cleanup, regressions and evidence

Defer fixed cleanup in the Go checker and repeat it in the outer driver, including
failure paths. Require absent lo1 and absent ownership marker after cleanup,
matching complete native ifconfig -A configuration hashes before/after, original
lo0 configuration hashes and existing five preservation snapshots. Qualification
fails if restoration cannot be proven. Remove owned processes/listeners, state
and credentials; require VM teardown, unchanged immutable base and frozen source.

Add wire regressions rejecting skipped first publications, altered prefixes,
invented pre-creation samples, nonzero/substituted native counters, wrong index/
MTU/source timestamps, present rows for missing points, null-as-zero, rates across
gaps and incorrect adjacent continuous pairs. Wider receipt requires all prior
checks plus four recreation checks in exact order; older/retagged partial receipts
and absent authority/restoration flags or hash equality cannot qualify.

Run foundation/build/Go/race/bounded fuzz host gates separately. Execute every
component Test/Fuzz seed, ordinary/PF and all twenty-two history checks in the
native guest at signed committed clean frozen candidates. Startup suites are
compiled only and native fuzz executes seed corpora. Export only allowlisted
names/counts/hashes/flags/receipts, retaining failed attempts at actual candidates;
never publish raw inventory/totals/process rows, credentials or host paths.

Counter decreases/reset with nonzero traffic, other identity clues, backward/
overlapping clocks, physical NICs, external wire metering, atomic reads, interface
lifetime, forwarding under this fixture, browser/accessibility, sustained resource
qualification and full M1 remain separate. No product operation or dependency is
added. This intentionally changes the disposable fixture during its interval;
before/after restoration is required, not read-only preservation during mutation.
