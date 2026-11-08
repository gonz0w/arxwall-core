# Native history MTU identity transitions Test Design

Date: 2026-10-12. Status: Implementation candidate for Conformance #59.
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01 and BUILD-01; parent Conformance #15.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[preceding profile](M1-native-history-initial-identity.md),
[OpenBSD ifconfig](https://man.openbsd.org/OpenBSD-7.9/ifconfig.8).

`make native-history` extends the previous fifteen-check profile with three
actual native MTU transition checks, before fresh-context initial-identity tests.
The wider receipt kind and all eighteen ordered checks are mandatory. Earlier
receipts retain their original scope. Product operations and authority do not
change; this is a disposable fixture mutation, not read-only preservation during
its intentionally changed interval.

## Fixed authority and fixture

An original test-only C controller runs outside the private jail on the explicitly
owned OpenBSD 7.9 AMD64 QEMU guest. It accepts only preflight/change/restore with no
additional arguments, requires real/effective root and the exact kernel profile,
and uses SIOCGIFMTU/SIOCSIFMTU only for fixed lo0. The admitted initial MTU is 32768;
change requires that initial value and sets 16384. Restore accepts only the changed
value or the already-restored initial value, and verifies the resulting MTU.
No arbitrary interface, value, address, route, clock, PF or service action exists.
Preflight reads only; a different native profile fails without modification.

Checksum the source before compiling with native base cc, warnings as errors and
static linking. Verify fixed-profile read and wrong-user/unknown/extra-argument
refusals before long builds; retain the compiled image hash. Core, CLI, Console
and independent counter oracle continue as UID/GID 32767 without supplementary
groups. Only the fixture controller has native write authority. It is never a
product helper or management operation. The live fiber gateway and other lab
systems are outside the fixture.

## Exact publication and independent sources

Independently bracket a ready pre-change lo0 sample and verify its observed index
and initial MTU against the original getifaddrs C oracle. Require current public
collection idle, the exact selected predecessor, and the explicitly launched
Core's expected native UID/GID/state. Stop only that owned process and observe
stopped/childless state; a racing collection fails rather than being hidden.
There is no artificial 35-second delay for this case.

While Core is stopped, invoke the fixed native change and take the lower
unprivileged getifaddrs counter read at the new MTU. Resume the same Core only
inside the bracket; request collection and explicitly select predecessor + one,
even if a periodic tick publishes another generation. All counter sources and
selected counter read times/totals must fit the lower/upper native bracket with
matching index/MTU and nondecreasing totals. Independently verify selected lo0
history's index/MTU against another native read while the fixture is stable.

Require the entire old history prefix unchanged and exactly one adjacent point:
fresh ready interface/counter attempts, MTU 16384, unchanged public index/domain/
flags, real totals, identity-changed continuity and explicit null delta. The
counter intervals must be nonoverlapping and separated by at most 30 seconds,
excluding timing/reset ambiguity. Index/MTU have an independent kernel source;
domain/flags are unchanged public clues, not additional native oracle claims.
Each selected history identity agrees with its public interface row and each
counter total/MTU/interval with its public counter source. CLI plus compiled
Console full/fragment tables/source links/SVG match; old views stay pinned.

Bracket the subsequent selected ready publication. Every newly appended pair is
adjacent and has the changed identity, exact nonnegative source differences and
elapsed nanoseconds. Intermediate periodic points have public source/view
comparisons; brackets cover the selected publications. The transition point is
the new baseline with null delta; continuous rates start from that point and do
not bridge the different identity.

Repeat the owned idle stop, fixed restoration, lower bracket and same-process
resumption. Require the exact first restored point to show identity-changed/null
delta with MTU 32768, then bracket subsequent continuous resumption. All changed,
original and restored selected windows preserve their full prefixes and views.
Cleanup calls the idempotent fixed restoration even on failure. Hash the complete
native `ifconfig lo0` configuration before/after and require exact equality in
addition to the existing five configuration/PF/forwarding/route/service snapshots.
A failed restoration fails qualification even if process and VM teardown succeed.

## Existing periodic-collection boundary

For unchanged/failure-state native brackets, after the lower native read drain
any already-running collection through public current/collecting status. Anchor
the explicit refresh to the completed current generation, then require a newer
completed publication. An older caller generation cannot admit a periodic point
whose counter read preceded the lower bracket. Both waits are bounded and honor
the controller deadline. All interval/value guards remain strict. Exact startup
and mutation/recovery callbacks keep their original sequence-one/next-publication
selection; they never skip the transition to obtain an easier bracket.

## Regressions and gates

A deterministic HTTP regression drains an already-running periodic collection,
refuses its completed point as the fresh sample, and waits for the explicit
refresh publication. Wire regressions reject a skipped first publication, changed prefixes, unchanged/
borrowed MTU, changed index/domain/flags, absent identity/delta fields, fabricated
rates, reset/decreasing totals, overlapping/delayed intervals and any incorrect
intermediate continuous source pair. Missing/duplicate/substituted kernel
index/MTU sources fail. Historical receipts, a renamed older receipt without all
new checks, missing authority or restoration flags cannot qualify this profile.

Require clean signed frozen source closure and unchanged executed inputs; every
component Test/Fuzz seed, ordinary/PF and eighteen history checks; authority and
bootstrap refusals, image hashes and copied permissions/mode restoration; native
loopback restoration, five preservation comparisons, both owned Core/Console
process/listener cleanups, state/credential removal, VM teardown and immutable
baseline. Host foundation/build/Go/race/bounded-fuzz gates pass separately.
Startup suites are compiled only; native fuzz runs seed corpora. Export only
fixed names/counts/hashes/receipts. Never export raw inventory/totals/process rows,
credentials or host paths. Retain failures at their actual executed candidates.

Only an observed MTU clue change of selected lo0 is qualified. Counter reset,
interface recreation/index/domain/flag changes, backward/overlapping clock cases,
physical NICs, external wire metering, atomic reads, interface lifetime, forwarding
under these fixtures, browsers/accessibility, sustained resources and full M1
remain separate. No runtime dependency, product injection option or persistent
service is added. Parent #15 remains open.
