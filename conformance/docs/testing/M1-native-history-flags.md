# Native interface flag identity transitions Test Design

Date: 2026-10-12. Status: Implementation candidate for Conformance #63.
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01, BUILD-01; parent #15 remains open.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[preceding twenty-two-check profile](M1-native-history-recreation.md),
[OpenBSD flags ioctls](https://man.openbsd.org/OpenBSD-7.9/netintro.4),
[OpenBSD debug flag](https://man.openbsd.org/OpenBSD-7.9/ifconfig.8).

## Fixed authority and independent native oracle

Original test-only native base C controller requires real/effective root,
OpenBSD 7.9 AMD64, exactly preflight/change/restore and no other arguments.
It uses SIOCGIFFLAGS/SIOCSIFFLAGS for fixed lo0, admitting initial common flags
0x8049 (UP/LOOPBACK/RUNNING/MULTICAST) and MTU 32768. Change adds only IFF_DEBUG
(0x4), yielding 0x804d; restore admits only that changed value or the original
value and verifies the result. UP remains set. It has no address, physical
interface, arbitrary flag/path/value, routing-domain, route, PF, service or clock
operation. Preflight only reads. Driver debugging behavior/security policy are
not claims: the changed flag is a history identity clue in a disposable guest.

A separate original fixed read-only C oracle accepts no arguments, requires the
same kernel profile and UID/GID 32767, reads SIOCGIFFLAGS and SIOCGIFXFLAGS
for lo0 and emits a bounded version-2 frame with separate canonical unsigned
16-bit common and extended values. Compose common | (extended << 16), matching
[ifconfig's full public field](https://github.com/openbsd/src/blob/master/sbin/ifconfig/ifconfig.c).
No guessed extension or masking of the public field is admitted; extended flags
must stay unchanged across the DEBUG-only transition.
Both signed-short ifreq flag reads are converted through unsigned short before comparison
or output. Go validates exact framing, canonical decimal, range and total size;
no guessed/truncated/duplicate/substituted output is admitted. Root/wrong-argument
oracle calls are refused, as are wrong-user/unknown/extra controller arguments.

Checksum both sources before native static base-cc compilation with warnings as
errors. Require read-only preflight, correct initial unprivileged oracle and all
refusals before long Go builds; retain source/image hashes. Product processes and
all independent kernel reads remain UID/GID 32767 without supplementary groups.
Only the fixed test fixture receives native write authority. Use the explicitly
owned disposable QEMU guest, never the live lab systems.

## Exact transition and continuous source comparisons

Run after native MTU restoration and before fresh-context startup/recreation.
Bracket a ready lo0 predecessor and independently compare its flags through the
new oracle, plus index/MTU through original getifaddrs. Require public collection
idle at that exact predecessor and the owned Core's native UID/GID/state. Stop
only that Core, observe stopped/childless state and invoke fixed flag change.
Independently verify the old native identity while held before writing;
exact first-publication checks still reject any race between idle selection and
suspension. Core HTTP is suspended too, so no API request runs while it is held. Pinned view checks follow the transition, retaining
strict old-view equality without consuming the pre-pause idle interval. Apply the
same held-identity ordering to existing MTU changes/restoration. Independently
verify changed flags before the lower getifaddrs counter read.
Resume the same Core inside the bracket and select exactly predecessor + one,
even if a periodic tick also publishes another point. A race fails qualification
rather than skipping a transition to obtain an easier bracket.

Require complete counter sources and selected read intervals/totals to fit the
lower/upper native bracket. The entire old history prefix stays unchanged and
exactly one adjacent point is appended: ready native sections, changed flags,
unchanged index/MTU/domain, nondecreasing real totals, identity-changed continuity
and explicit null delta. Counter intervals are nonoverlapping and separated by
at most 30 seconds, excluding reset/timing ambiguity. Another unprivileged flags
oracle read and native index/MTU check match the selected public history identity.
Each history identity also matches its public interface row; totals and counter
attempt timestamps match its public counter page.

Bracket the subsequent selected publication. Every appended adjacent pair has
changed flags, unchanged identity, exact source differences and elapsed
nanoseconds; rates begin at the transition point and never bridge old flags.
Intermediate periodic points have public source/view comparisons; native brackets
cover selected points. Actual CLI and compiled Console full/HTMX fragment table,
source links and SVG match pinned API history. Old views remain immutable apart
from allowed read-time freshness aging.

Repeat exact idle stop, fixed restoration, independent restored-state read and
same-process resume. The exact first restored point is identity-changed/null delta
with original flags, then subsequent adjacent source pairs resume continuously.
Changed/original/restored selected histories keep their prefixes and pinned views.
Flags are observation clues, not proof of interface object lifetime or atomic
sampling. Routing-domain parity remains a public-source comparison, not a new
independent native domain claim.

## Regression, restoration and qualification gates

Defer idempotent fixed flag restoration in the checker and repeat in the outer
driver, including failure paths. Require successful restoration plus existing
complete native lo0/ifconfig -A before/after hash equality, owned lo1/marker cleanup
and five configuration/PF/forwarding/route-topology/service-name comparisons.
This intentionally changes the disposable fixture during the interval; it does
not claim uninterrupted read-only preservation during that mutation. Remove all
owned processes/listeners/state/credentials; require immutable base, VM teardown
and frozen executed source closure.

Behavioral regressions reject skipped first changes/restoration, altered prefixes,
unchanged/borrowed flags, changed other identity clues, missing nullable fields,
invented/cross-gap rates, decreasing totals, overlapping/delayed reads, incorrect
intermediate source pairs and malformed/substituted native flags. Require all
prior checks plus three new flag checks in exact order and the wider receipt kind;
older or retagged partial receipts, absent refusal/restoration flags or invalid
configuration hashes cannot qualify.

Run host foundation/build/Go/race/seven bounded fuzz gates separately. Execute
all component Test/Fuzz seed groups, ordinary/PF and twenty-five history checks
at signed committed clean frozen candidates on OpenBSD 7.9 AMD64. Startup suites
are compiled only; native fuzz executes seed corpora. Export only fixed names,
counts, hashes, flags and receipts. Retain failed candidates at their exact stage;
never publish raw inventory/totals/process rows, credentials or host paths.

Nonzero counter reset, other index/domain/flag cases, clock adjustment, physical
NICs, external wire metering, atomic reads/lifetime, forwarding under these
fixtures, browsers/accessibility, sustained resources and full M1 remain separate.
No product mutation operation, runtime dependency or persistent service is added.
