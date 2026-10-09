# Counter history native cache qualification

Date: 2026-10-09. Scope: internal synthetic counter-history/cache behavior on
disposable OpenBSD 7.9 AMD64; public history transport and M1 acceptance remain open.

Qualified candidate: `c61062a7348b2901f102c426f4c7ef4509092632`, clean SSH-signed
and DCO-signed-off revision. The [sanitized receipt](counter-history-2026-10-09.json)
records the complete transitive product source closure, required tests, binary,
VM/kernel and isolation comparisons. This documentation follow-up does not change
qualified source. Related: [ADR 0011](../../adr/0011-counter-history-cache.md) and
[history Test Design](../../milestones/M1/history-TDD.md).

## Results

All 25 required top-level cache/PF-cache/history tests and the traffic fuzz seed
runner passed as nobody on the actual guest kernel. The executable is a Go
1.27.1 pure-Go OpenBSD AMD64 cross-build, SHA-256
`1ad3d23da18c18de6b8215b82a76ac3814cf515a48e1a71bf34a61805169eb8d`.
This scoped native suite uses synthetic observations; it does not execute the
ordinary native inventory collector or PF helper.

Coverage includes exact full-width counters/deltas and nanosecond separation,
genuine zero traffic, failure without repeating retained totals, reset/recovery,
observed identity change and uncertainty, disappearance/reappearance, independent
counter read intervals, overlap/backward/late reads, inclusive hour clipping,
clock jumps, 360-point views and the 367-frame shared journal. The maximum
population test fills 128 interfaces and verifies stable samples for all eight
retained generations. Source/reader pointer mutation, concurrent publications,
interface churn, malformed/duplicate names and union limits have regression tests.

Host foundation/lint/secrets and all 46 Python regressions passed. Normal and
pure-Go tests, host race tests and OpenBSD cross-builds passed. Fifteen seconds
of focused arithmetic/timing fuzzing executed 1,784,329 cases; existing PF
request/response, native parser and management selector fuzz gates also passed.
Race instrumentation and fuzzing ran on macOS ARM64, not the OpenBSD guest.

All eight existing independent portable Core/Console/CLI composition checks
passed. The receipt identifies each repository revision. Those checks exercise
the existing public observations, authentication, browser sessions, refresh,
restart/expiry and owned process/listener shutdown. Core product source is
unchanged between that build and the native-qualified runner-fix revision.
These checks do not exercise a public history endpoint, which does not exist yet.

## Isolation and runner correction

The pinned OpenBSD 7.9 image ran under QEMU 11.1.1 TCG on an ARM64 host with four
virtual CPUs and 4096 MiB RAM, isolated user networking and no host mounts or guest
egress. The bootstrap SSH key was rotated and verified rejected before baseline.
Configuration files, PF rules, forwarding settings, enabled services and route
topology passed the before/after comparison. Activity counters may change with
SSH traffic. The VM was destroyed and the base image verified unchanged. Source
hashes were checked again after the run; no persistent product service was enabled.

The first attempt at `ba74b50bc20ee7b3620f5b68ab4cd2f5fd494817` failed because
the native runner inherited root's unreadable working directory. Go's fuzz seed
runner tried to inspect relative `testdata` and received permission denied.
The run was not qualified; its VM cleanup and baseline checks completed. The
runner now changes into its readable fixture directory after becoming nobody,
with a regression check. A fresh VM run on the corrected signed candidate passed.
Qualification also rejects missing/skipped required tests, a zero exit without
final PASS, changed source, dirty candidates and failed isolation/teardown gates.

## Remaining work

Management still reports `implemented.counter_history: false`. The history API,
CLI and accessible Console charts need their own contract and consumer evidence.
Real collector/history/CGo composition, service confinement, forwarding acceptance
and hardware performance remain open. Bounded sample storage does not establish
combined RSS, CPU or latency budgets. Observed identity clues and wall-clock read
intervals cannot prove interface lifetime or physically accurate throughput.
The patch list is an input, not a claim of current errata/release qualification.
