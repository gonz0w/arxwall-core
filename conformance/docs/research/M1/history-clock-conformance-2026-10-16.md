# Native history clock rollback and restoration

Date: 2026-10-16 (project local date). Status: Scoped native pass; full M1 open.
Related: [Test Design](../../testing/M1-native-history-clock.md),
[Conformance #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[Core #43](https://github.com/gonz0w/arxwall-core/issues/43),
[Core PR #88](https://github.com/gonz0w/arxwall-core/pull/88),
[Conformance PR #99](https://github.com/gonz0w/arxwall-conformance/pull/99) and
[sanitized receipt](history-clock-conformance-2026-10-16.json).
Traceability: M1-002/005/009; COUNTER-01, CONTRACT-01, NOCHANGE-01 and BUILD-01.

## Result and exact candidates

A fixed native controller stepped only the disposable guest CLOCK_REALTIME back
600 seconds while the owned, idle Core was independently observed stopped and
childless. The independently bracketed exact next publication contained one ready
lo0 timing-gap point with null delta, unchanged clues and nondecreasing actual
totals. Every previously selected sample was demonstrably future-dated relative
to that publication and excluded. Same-process continuous collection resumed at
the shifted time with exact integer differences and elapsed nanoseconds.

Restoration projected the original wall clock using elapsed CLOCK_MONOTONIC time.
The exact first restored publication contained the unchanged original prefix,
then the unchanged shifted prefix and one new ready timing-gap/null-delta point.
Original frames reappeared without being rewritten or silently discarded. The
next eligible continuous collection resumed without bridging either clock gap.

API, original-JSON CLI and compiled Console full/fragment source/table/SVG views
agreed, including immutable pinned original, shifted and restored selections.
Selected publications used independent before/after native counter brackets and
actual index/MTU reads; other identity clues were compared as public facts.
Intermediate continuous pairs used independent public source-page checks. This
does not imply an external wire meter or an atomic kernel snapshot.

| Executed repository | Exact revision | Signature |
|---|---|---|
| arxwall-core | `fd6c8e3d8a5fb79f64992c8b089434481bf4fdda` | Trusted SSH signature and author DCO verified |
| arxwall-console | `43e67107c42b0f3441bd2c1b5272506bb2ef1199` | GitHub merge signature verified valid |
| arxwall-conformance | `1472d363c553cc95ad089433d175ba8b07612598` | Trusted SSH signature and author DCO verified |

All candidates were clean and frozen. The 347 selected files
(Core 148, Console 41, Conformance 158)
matched committed/current blobs before and after execution. The evidence-only
follow-up changes no selected input.

OpenBSD 7.9 AMD64 ran under QEMU emulator version 11.1.1 TCG on Darwin ARM64,
with 4 CPUs and 4096 MiB. Pinned Go 1.27.1 built
Core/CLI natively with CGo. Checksum-verified pure-Go Console/checker/component
cross-builds actually executed on the target kernel. Startup suites compiled
only; native component fuzz executed seed corpora. Host race/mutation fuzz
evidence remains separate.

## Mandatory checks and restoration

All 179 independent native component Test/Fuzz seed groups, 19 ordinary read
checks, 18 aggregate PF checks and 34 ordered history checks passed. The ordinary
composition independently compared 4 raw counter rows and 8 IPv4 / 14 IPv6 routes.
All thirty earlier history cases remained mandatory. The four added checks were:

- `history-native-backward-clock-first-gap-and-future-frame-exclusion`: passed.
- `history-native-backward-clock-continuous-with-pinned-original-views`: passed.
- `history-native-clock-restoration-gap-and-original-frame-reappearance`: passed.
- `history-native-restored-clock-continuous-without-gap-bridge`: passed.

The fixed controller required real/effective root, exact release/architecture
and securelevel one; no securelevel downgrade or host clock write occurred.
Eight preparation controls proved preflight, wrong-user/unknown/extra-argument,
missing-verification and invalid-marker refusal. No preparatory clock step was
performed. The controller accepted no caller-selected time, delta or path.
Its exclusive root-owned 0600 single-link/no-follow marker bound restoration to
the original wall/monotonic pair, a thirty-minute elapsed bound and two-second
sampling/scheduling tolerance. This is an owned fixture record, not a product
journal, generic trusted path verifier or reboot recovery protocol.

Deferred restoration passed, as did independent outer restore/verify. The outer
controller removed the verified restored record and required preflight to prove
both markers absent. Existing interface, MTU, flags, command image, mode, ledger,
credential, owned product/listener and state restoration checks passed. Public
products and independent native reads retained UID/GID 32767 without supplementary
groups. Test-only root authority did not extend any product operation.

All five configuration/PF/forwarding/route-topology/service-name preservation
gates passed. Raw route usage/reference hashes may change; topology preservation
is the required route predicate. Bootstrap-key revocation, owned VM teardown,
immutable base and source integrity passed. No raw clock values, private marker,
process census, credential or inventory is exported.

Host `make check lint test secrets go-check` passed in Conformance (91 Python
tests) and Core (115 Python tests), with CGo/pure-Go tests and OpenBSD cross-builds.
Both repositories passed race and their ten bounded host mutation fuzz targets.
Regressions reject skipped first points, retained future
frames, fabricated slopes, substituted clues, counter decreases, changed
original/shifted prefixes and retagged historical receipts. The whole history
controller budget is nine minutes, outer invocation ten; product deadlines and
earlier individual fault budgets remain unchanged.

## Attempts and remaining scope

The first frozen candidate `73cbd666f9d8bfa70b3ed2afe4498888bef9f2d0`
passed components, ordinary/PF composition and preparation but failed at
`history-concurrent-timeout-gap-cleanup-and-native-recovery`, before any new clock
scenario. The exact assertion/cause was not retained; it remains unqualified.
Earlier interface/tool fixture restoration, all five preservation gates, bootstrap-key
revocation, owned VM teardown, base and source checks passed. Its clock-restored
flag was false because no clock scenario created a restoration record; this is
not a clock restoration pass. Private report and sanitized attempt are retained.

The follow-up adds fixed failure substeps for that existing pressure/recovery
phase. Every assertion, six-second failure bound, two-second burst bound and
product deadline is unchanged. It does not claim a known root-cause fix or retry
the failed scenario in place.

The second run at Conformance `858d6ba4dcac9437930bfdeb2161c2cc8a84b25c`
and Core `3796c19a4312f94f0ca6281b6f5fbdf23c0d8e9e` passed that pressure phase
but failed the first backward-clock history envelope. All clock/interface/tool
restoration, preservation, teardown and source gates passed; this attempt remains
unqualified. Source review found that Core compared publication times retaining
monotonic readings, permitting future wall-dated frames after a real rollback;
[Go documents these comparison semantics](https://pkg.go.dev/time#hdr-Monotonic_Clocks).
Add-based synthetic unit clocks move both readings together and had not exposed
the divergence. The independent validator's future-frame gate was not relaxed.

The third attempt used corrected Core `fd6c8e3d8a5fb79f64992c8b089434481bf4fdda`
but failed an earlier owned-Core timing fixture at
`history-owned-core-pause-native-timing-gap-and-pinned-views/observed-suspension/stopped-before-pause`.
That label covered stopped-state observation or the following childless refusal;
the exact cause was not retained. Clock scenarios were unexecuted, clock
restoration remained unqualified, and all earlier fixture/preservation/teardown/
source gates passed. The next diagnostic-only follow-up separates stopped-state
and childless gates without changing assertions, waits, signal authority or the
rule that a collection racing suspension fails qualification.

The focused Core correction compares only wall time for public history-window
membership, preserving monotonic deadlines/scheduling. A fresh fourth complete
run passed at the named candidates above with unchanged independent clock
assertions. Merge Core #88 before Conformance #99. This evidence does not
requalify forwarding during these faults, within-command clock overlap,
genuine nonzero native counter reset, unobserved interface lifetime changes,
installed services/accounts, reboot, browser engines/accessibility, sustained
resource/performance/hardware, NAT/VPN or complete M1 acceptance. Historical
receipts retain their own candidates and limits. Conformance #15's broader second
criterion and both Core #43 acceptance criteria remain unchecked.
