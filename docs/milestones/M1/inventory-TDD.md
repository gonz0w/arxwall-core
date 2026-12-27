# Unprivileged inventory Test Design

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [requirements](PRD.md), [engineering](EDD.md),
[decision](../../adr/0006-unprivileged-inventory.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-001 / NATIVE-01 | Disposable 7.9 AMD64, UID nobody, synthetic IPv4 aliases and long IPv6 loopback alias | All five fixed sections ready; interfaces/indexes/addresses match Go's independent native API; counters bracketed by separate getifaddrs probe; routes match separate route utility |
| M1-001 / PARSE-01 | Research format fixtures, aliases, scoped/long IPv6, abbreviated IPv4 prefixes, default/linked/multipath/empty routes | Selected facts retained; no repeated counter summation; missing MTU absent; empty route facts explicitly empty |
| M1-002 / FAIL-01 | One section timeout, another malformed, remaining reads valid; unsupported OS/profile, parent deadline and root launch | Distinct status/time intervals; no failed facts; valid sections survive; OS failure leaves networking not-collected, unsupported profile remains unsupported; unidentified OS stops networking reads |
| M1-003 / PRIV-01 | Inspect fixed paths/argv; root negative test; inherited env/stdin and failed launch fixtures | No arbitrary selector, shell or PF access; root refused; no inherited test secret/stdin or raw diagnostic return |
| M1-007 / LIMIT-01 | Both output streams flood, child stalls, exited leader leaves pipe-holding descendant, pre-cancellation | Combined cap; deadline closes pipes/kills owned group before direct child reap; no running descendant from tested fixture |
| M1-007 / PARSE-01 | Truncation, invalid UTF-8/control bytes, duplicate selected records, changed headers, bad mask/prefix, negative/overflow counters, oversized lists/lines/output | Whole section rejected; bounded allocations/lists; no guessed or prefix facts |
| M1-009 / BUILD-01 | Local race/fuzz, native CGo compilation, independent disposable tests and snapshots | Exact source/toolchain/binary/header/kernel hashes, required root and unprivileged tests, VM teardown and unchanged baseline |

For LIMIT-01, simulate delayed cancellation on both sides of command launch.
An already expired budget must prevent launch. A child that exits successfully
after the parent deadline but before cancellation must still yield timeout
and no facts. Check direct-child reap and absence of its PID and process group.

For FAIL-01, expire the shared parent deadline before its timer fires. Require
no identity queries or commands, timeout on all six inventory sections and
no facts. An identity failure with parent budget remaining still leaves
dependent reads not-collected, except for an unsupported release.

For [#43](https://github.com/gonz0w/arxwall-core/issues/43), extend LIMIT-01
to cancellation after launch. Have a finite fixture write partial facts and
diagnostics, start a descendant and signal readiness with a private marker.
Cancel once with both pipes open and once after early EOF. Require canceled
status, no returned bytes, successful group signaling, direct child reap and
absence of the original PID and group. This exercises user-space cleanup.
PF kernel wait behavior needs separate OpenBSD evidence.

For the [readiness worker's combined output limit](service-health/installed80.md),
exercise the command runner with a 16-byte frame and 48 diagnostic bytes in
both write orders. At 64 bytes a successful command returns only the frame.
One extra byte on either stream must yield limit-exceeded and no facts.
A nonzero exit at the limit must yield native-error and no facts. Verify
direct-child reap and terminal group absence in each case.

For [#146](https://github.com/gonz0w/arxwall-core/issues/146), compare the
three fixed identity queries with the independent base utility. Exercise
cancellation between queries, refusal, missing values, wrong release and
deadline expiry. Require commands that close both streams early to preserve
their eventual success, failure or timeout. PERF-01 separates opt-in CPU
batches from the five-minute process and reaped-child measurement. See the
[OpenBSD results](../../../conformance/docs/research/M1/idle-cpu-2026-12-13.md).

The [startup cost experiment](../../research/M1/startup-cost-2026-12-13.md)
pairs each fixed utility with a compiled no-op in the same executor. Exercise
the measurement path for success, failure and timeout. Check group absence
and result visibility after reaping. Normal collection supplies no sampler.
Require all five pairs, 20 measurements per arm, consistent timing and CPU
totals, three accepted host-load windows and the ordinary inventory gates.
A busy window cannot count toward the required three. A timeout waiting for
spare capacity leaves the experiment unqualified.

The native fixture populates only three loopback aliases before baseline snapshots.
It does not modify persistent configuration or the lab. Counter oracles bracket
real reads because SSH traffic changes counts. Route comparison excludes only
Refs/Use activity; selected destination/zone/gateway/flags/MTU/priority/interface
facts must match independently before and after the sample. Go net.Interfaces
and Interface.Addrs provide independent interface/address paths; the C counter
oracle uses getifaddrs and no production parser. Test all unit cases natively as
nobody and separately require root refusal. The root-only entry point's skip in
the unprivileged run is expected and covered by the separate required root run.

A bounded fuzz target exercises every parser; selected lists must remain within
limits. Native source transfer allows only inventory Go files, the required
OpenBSD platform package's non-test Go files, the counter oracle, the no-op C
control, Go module and four synthetic format fixtures. Symlinks/credentials/unrelated source
are excluded and any required native failure prevents a successful receipt.

No authentication, HTTP/cache/generation retention, counter-reset/rate calculation,
PF labels, service health, current-errata acceptance, hardware/performance, process
confinement, forwarding/restart or full M1 acceptance is established here.

The owned executor uses fixed non-consuming `childExited` and signal operations;
fallible test assertions inspect recorded facts after terminal cleanup. A private
test-only sole-wait transfer surrenders custody before its callback. Its finite
fixture recipient reaps, including panic/Goexit cases; the source owner never
signals, waits again, or claims its own reap after that handoff. PID and original
group absence are checked independently. Unknown/ECHILD observation errors return
native-error and never restore authority through a fresh PID lookup. Portable
checks do not establish native process or descriptor qualification.
