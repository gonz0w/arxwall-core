# Native history clock transitions

Date: 2026-10-16. Status: Scoped native pass at the named candidates; full M1 open.
See [candidate-bound evidence](../research/M1/history-clock-conformance-2026-10-16.md)
and [sanitized receipt](../research/M1/history-clock-conformance-2026-10-16.json).
Tracks Conformance #15 and Core #43: M1-002/005/009, COUNTER-01, CONTRACT-01,
NOCHANGE-01 and BUILD-01. Related [history contract](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md)
and [preceding profile](M1-native-read-refresh-pressure.md).

## Fixed disposable authority

Extend `make native-history` with one original base-C clock controller on the
owned OpenBSD 7.9 AMD64 guest. Require real/effective root and securelevel exactly
one; never lower securelevel or change the host clock. Only preflight/change/
restore/verify are accepted, with no caller-selected date, delta or path. Public
Core/CLI/Console and independent counter reads keep UID/GID 32767 and no groups.

Change creates an exclusive root-owned mode-0600 single-link/no-follow marker
containing the sampled guest real and monotonic clocks, then steps CLOCK_REALTIME
back exactly 600 seconds. The marker is a private test artifact, not a journal
schema or reboot recovery promise. Restoration projects the sampled original wall
time using elapsed monotonic time, allowing only an observed original or shifted
timeline within two seconds and at most thirty minutes elapsed. Invalid metadata,
marker bytes, unknown timeline or elapsed context refuses rather than choosing a
new time. The bound allows syscall sampling/scheduling skew; it is not precision
timekeeping. This fixture never tests clock mutation on a live lab system.

After restoration the marker is renamed to a fixed restored record. Verify must
observe absent active marker, that restored record and the projected timeline.
An idempotent restore verifies the same record without resetting the clock again.
Read-only preflight requires neither marker. Preparation checks profile, wrong
UID, unknown/extra arguments, missing verification and invalid marker refusals;
no preparatory control steps the clock. Source/image hashes are frozen before
the full component/read/PF/history composition.

## Four grouped public checks

1. Obtain an independently bracketed ready lo0 predecessor. Require collection
   idle; stop only the launched Core, independently observe stopped/childless
   native state, apply the fixed rollback and resume inside the lower/upper native
   counter bracket. Select exactly predecessor + one. Every earlier selected
   point is now future-dated and excluded; exactly the new ready point remains,
   with unchanged clues, nondecreasing actual totals, timing-gap and null delta.
2. Require subsequent adjacent continuous points at the shifted time, with exact
   integer differences and elapsed nanoseconds, full unchanged shifted prefix and
   API/CLI/full/fragment Console source/table/SVG comparisons. The old original
   selected window remains immutable despite the changed wall clock.
3. Take the current idle shifted predecessor, hold the same owned Core and restore
   through the fixed controller. Select exactly its next publication. The original
   pre-rollback frames become eligible again: require that exact original prefix,
   followed by the exact shifted prefix and one restored ready timing-gap/null
   delta point. Do not silently discard original frames or bridge the forward
   separation. Existing observed counter/identity sources and views still agree.
4. Require subsequent adjacent continuous resumption from the restored point,
   checking every intermediate source pair and pinned original/shifted/restored
   API/CLI/full/fragment Console views. No slope crosses either clock transition.

Native sources independently bracket selected publications and verify index/MTU;
other identity clues are unchanged public comparisons. Controller sampling
independently bounds each clock operation. Product clocks, collectors and timestamps
are not replaced or injected. Product operations remain read-only while this
test-only controller intentionally changes the disposable guest clock.

## Restoration, regressions and evidence

The Go checker attempts fixed restoration even after its normal context expires;
the outer VM controller repeats restore/verify, removes the verified restored
record, and requires preflight to prove both markers absent before preservation/teardown.
Restoration failure fails qualification. Keep every earlier thirty history check,
component/ordinary/PF gate, interface/tool/mode restoration, authority/bootstrap,
source binding, owned process/listener/state cleanup, VM teardown and immutable
base verification. The wider kind requires all 34 ordered checks and new clock
authority/restoration flags; retagged historical receipts cannot qualify it.

The whole disposable history controller receives nine minutes and the outer SSH
invocation ten minutes for the extended scenario set. Product command deadlines,
collection intervals, rate limits and previous individual fault budgets do not
change. The clock step consumes no host-side time and cannot extend monotonic
timeouts. Those clock semantics follow [clock_gettime/clock_settime](https://man.openbsd.org/OpenBSD-7.9/clock_gettime.2)
and [securelevel](https://man.openbsd.org/OpenBSD-7.9/securelevel.7); actual behavior
still needs its named native candidate receipt.

The real step exposed Core's preference for monotonic publication comparisons
when selecting a serialized wall-time window. [Core PR #88](https://github.com/gonz0w/arxwall-core/pull/88)
normalizes only window membership to wall time. The independent clock assertions
were preserved. Three unqualified attempts, including two earlier fixture
refusals, remain recorded; precise pressure and stopped/childless failure stages
do not change conditions, waits or successful check names. The fourth full run
passed all mandatory gates; it does not establish fixture infallibility or close
broader acceptance. Merge Core #88 before Conformance #99.

Wire regressions reject skipped first points, retained future frames, borrowed
slopes, substituted clues/totals, failed/overlapping source intervals, changed
original/shifted prefixes and missing restoration frames. Host foundation/Go/
race/bounded fuzz gates remain separate. Native fuzz executes seed corpora;
startup suites compile only. Export hashes, fixed check names and flags, not raw
clock values, inventory, process rows, credentials or private markers. Keep every
failed candidate at its actual scope. No forwarding, real-browser/accessibility,
sustained resource/hardware, within-command clock step, exact wire throughput,
unobserved lifetime/reset or complete M1 acceptance follows from this profile.
