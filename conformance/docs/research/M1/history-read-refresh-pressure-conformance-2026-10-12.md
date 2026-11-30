# Native pinned reads and refresh coalescing

Date: 2026-10-12 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-read-refresh-pressure.md),
[Conformance #67](https://github.com/gonz0w/arxwall-conformance/issues/67),
[history #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[broader helper/read pressure #17](https://github.com/gonz0w/arxwall-conformance/issues/17),
[parent Core #43](https://github.com/gonz0w/arxwall-core/issues/43),
[sanitized receipt](history-read-refresh-pressure-conformance-2026-10-12.json).
Traceability: M1-002/003/005/007/008/009; FAIL-01, LIMIT-01, COUNTER-01,
CONTRACT-01, NOCHANGE-01 and BUILD-01.

## Result and executed candidates

After a fixed ten-second refill of the public six-token, 0.6-token/second
refresh allowance and a fresh independent native source bracket, ten
authenticated reader workers and three protected refresh workers started on
one barrier while the fixed private-jail native counter command was actually
stalled. The readers completed 20 GETs for the same selected history and raw
counter pages; every pinned fact and source interval remained exact apart from
permitted read-time freshness aging. Every burst refresh was either admitted as
coalesced or honestly refresh-throttled with canonical bounded Retry-After, with
at least one admitted coalesced response. Scheduled, unknown/busy replies,
changed facts or a burst with no admitted refresh would fail.

The complete burst finished inside its two-second functional bound. Both sides
of the burst observed the same publication collecting=true and exactly one new
native counter-start event in an independent fixed-byte ledger. An extra start,
publication change or premature completion would fail without choosing a more
convenient interval. HTTP response claims alone did not establish collection.

The exact next publication had a timeout within the existing 2–6 second native
allowance for the public three-second command budget. Raw facts remained retained;
lo0 history preserved its prefix and appended exactly one adjacent timeout point
with unchanged available identity and null totals/delta. The owned Core was then
observed stopped, at expected UID/GID and childless before same-process resumption.
Independent native getifaddrs brackets bounded the exact first recovered baseline
with null delta, followed by exact continuous arithmetic without bridging the gap.
Pinned API/original-JSON CLI and compiled Console full/fragment table/source/SVG
agreed for pre-pressure, failure, recovery and subsequent continuous views.

Subsequent checker refreshes honored at most two one/two-second throttle delays;
malformed delays, other refusals, unknown results and exhausted retries remained
failures. The pressure burst itself did not retry. Host/native component
regressions include a real HTTP fixture waiting for all 13 initial arrivals,
false-result rejection, retry exhaustion and cancellation.

| Executed repository | Revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `92119b0c1161bbdbe004478d17696d99b2a1f37d` | SSH signature and author DCO verified |

All candidates were committed, clean and frozen. All 268 selected
source files (Core 134, Console 38, Conformance
96) matched executed committed/current blobs before and after
execution. An evidence-only follow-up preserves the executed source closure.

OpenBSD 7.9 AMD64 ran under QEMU emulator version 11.1.1 TCG on Darwin ARM64,
with 4 CPUs and 4096 MiB. Pinned Go 1.27.1 built
Core/CLI natively with CGo. Checksum-verified pure-Go Console/checker/component
cross-builds actually executed on OpenBSD. Core startup suites compiled only;
native component fuzz ran seed corpora. Host race/fuzz evidence is separate.

## Mandatory outcomes

All 103 native component Test/Fuzz seed groups,
19 ordinary read checks,
7 aggregate PF checks and 30 ordered
history checks passed. Ordinary composition independently compared
4 raw counter rows, 8 IPv4 routes
and 14 IPv6 routes. Exact names and hashes are in JSON.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-stdout-limit-gap-retained-facts-and-pinned-views`: passed.
- `history-stderr-limit-gap-retained-facts-and-pinned-views`: passed.
- `history-nonzero-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-concurrent-pinned-reads-refresh-single-active-native-collection`: passed.
- `history-concurrent-timeout-gap-cleanup-and-native-recovery`: passed.
- `history-owned-core-pause-native-timing-gap-and-pinned-views`: passed.
- `history-timing-recovery-continuous-deltas-without-gap-bridge`: passed.
- `history-identity-denied-native-counters-retained-inventory-no-slope`: passed.
- `history-identity-repeated-denial-preserves-null-clues-and-pinned-views`: passed.
- `history-identity-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-native-mtu-change-exact-first-identity-gap`: passed.
- `history-native-changed-mtu-continuous-deltas-and-pinned-views`: passed.
- `history-native-mtu-restoration-gap-and-continuous-resumption`: passed.
- `history-native-flags-change-exact-first-identity-gap`: passed.
- `history-native-changed-flags-continuous-deltas-and-pinned-views`: passed.
- `history-native-flags-restoration-gap-and-continuous-resumption`: passed.
- `history-initial-identity-denial-first-native-counter-publication`: passed.
- `history-initial-identity-repeated-denial-no-inherited-inventory`: passed.
- `history-initial-identity-first-recovery-baseline-and-continuous`: passed.
- `history-native-created-interface-first-zero-baseline`: passed.
- `history-native-disappearance-exact-first-missing-gap`: passed.
- `history-native-repeated-absence-null-facts-and-pinned-views`: passed.
- `history-native-recreation-baseline-and-continuous-zero-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

## Authority, restoration and preservation

Products and independent native reads ran as UID/GID 32767 without supplementary
groups. The test-only wrapper admitted a single fixed ledger path with
O_APPEND/O_NOFOLLOW, regular-file/single-link/owner/mode checks and a prior-size
bound. It emitted only C bytes, never process identifiers, arguments, timestamps,
native rows or credentials. The root reader independently checked metadata and
refused excessive or nonfixed content. Fixed route operations did not add events.
This measures counter commands within the owned fixture, not OS-wide processes
or arbitrary helper requests; it does not establish an arbitrary-concurrency
disk budget.

Before native builds, three existing command-output preflights added exactly
three events. Wrong-user/extra arguments, mode 0400 and a second hard link were
refused without adding events; the owned link was removed, mode restored and
ledger emptied. Teardown required its empty hash plus exact owner/mode/link/size.
All ledger authority/preflight/restoration gates passed.

All existing authority/refusal, jail/image/library/tool hashes, credential/state
absence, configuration/PF/routes/forwarding/service-name snapshots, bootstrap
refusal, owned process/listener cleanup, VM teardown, immutable base and source
gates passed. Existing lo0 MTU/flags and owned lo1 recreation fixtures restored
complete original interface/lo0 hashes and removed owned interface/markers.
Public evidence contains fixed names/counts/hashes and sanitized receipts, with
no raw traffic/counters/inventory, credentials, keys or private paths.

## Host checks and scope

`make check lint test secrets go-check go-race go-fuzz` passed: 59 Python tests,
portable independent regressions and seven bounded fuzz targets. Candidate SSH
signature and author DCO were verified. The widened 30-check receipt requires a
distinct pressure kind and both ledger gates. Historical 28-check receipts retain
their actual candidate scope and cannot qualify this profile, even when retagged.

This is fixed functional concurrency qualification in a disposable guest, not
RSS/CPU/p95, sustained/repeated stress, hardware throughput or production traffic.
The timeout is an actual stalled test-only native command, not a natural device
failure. Source/public agreement does not establish atomic snapshots, interface
lifetime or external wire metering. Wrong helper peers/requests/descriptors,
arbitrary orphan discovery, unsupported/confinement profiles, remaining native
reset/identity/clock, forwarding-fault requalification, browser/accessibility and
full M1 remain open. Core #43, Conformance #15/#17 and M1 are not closed by this
slice. Products stay read-only; no dependency, installed service or live lab change.

The first frozen candidate reached the existing timeout case after the pressure
phase, then failed its grouped history assertion. It emitted no partial passing
receipt, so that stage alone does not identify which subguard failed. Every
component/read/PF, ledger authority/restoration, preservation, VM/base and source
gate passed. The signed repair places pressure after the original retained-source
fault/recovery series and adds finer failure-stage labels, preserving the exact
null-gap, retained-source, native deadline and recovery guards. The failed
candidate/stage/gates remain in the receipt. The second candidate completed the
original fault/recovery series, then failed the grouped pressure assertion; its
cleanup/source/preservation gates also passed. The next signed repair adds a
fixed ten-second limiter refill, a fresh independent source bracket and precise
pressure failure stages before the active interval. This controls phase setup;
once active, no burst retry/source substitution or assertion relaxation occurs.
The third candidate advanced through pressure and timing but failed the existing
identity-recovery assertion. Every cleanup/preservation/source gate passed again.
The next signed repair holds the observed idle/childless owned Core across the
lower native bracket and copied-interface-helper execute restoration, then resumes
that same process. Additional denied-source CLI/Console checks run after selecting
recovery, while exact-first baseline, all appended source/view and continuous
arithmetic guards remain mandatory. That stage alone does not prove a periodic
race caused the third failure. All failed candidates/stages/gates remain in JSON;
only the final fully passing rerun qualifies.
