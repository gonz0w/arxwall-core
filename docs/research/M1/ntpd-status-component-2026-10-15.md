# Confined ntpd synchronization component

Date: 2026-10-15. Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42).
Design: reviewed [ADR 0024](../../adr/0024-ntpd-status-read-boundary.md),
[service checks v1](../../contracts/service-checks-v1.md),
[Test Design](../../milestones/M1/service-health/ntpd-TDD.md).
[Machine receipt](ntpd-status-component-2026-10-15.json) and
[owned fixture guide](../../../tools/native-ntpd-status/README.md).

Scoped component qualification passed at signed/DCO executed Core
`eff777f4e72e5683d5254c0167b69724a58ce895`. The actual local daemon reported **unsatisfied**
for `ntpd.clock-synchronized`, agreeing with independent before/after native
decoder observations and the fixed ntpctl utility. This is local daemon evidence,
not independent clock accuracy, an upstream trust assessment or appliance health.
Synthetic synchronized frames are separate from the real daemon result.

This increment groups the reader, Core client, shared cache, additive JSON
resource, CLI, behavioral tests and native fault/recovery evidence. It supplies
selected NTP-01–NTP-11 component evidence under HLTH-001–007; the unexecuted cases
below remain gaps. Core #42, NTP-12, independent consumer/forwarding acceptance
and full M1 remain open. No live fiber gateway, NAS or compute system was used.

## Actual reader and public behavior

The dependency-audited static PIE uses OpenBSD base libc and authenticated
release headers. Its fixed root startup validates the installed image, protected
namespace and native endpoint/kernel peer, connects ntpd and binds its own
endpoint. Independent kernel observations then verified six IDs at the dedicated
unprivileged identity, zero supplementary groups, locked active empty unveil,
exact `stdio unix` pledge and a live reader. Listening and request/status I/O
follow permanent drop. Idle descriptor census was five; no child or persistent
root parent is part of the reader. Declared fixture provisions do not install
accounts, rc.d files or a product service.

Wrong caller IDs, malformed/truncated/extra requests and missing EOF were
refused. Exact admitted requests returned only the eight-byte typed private
frame plus EOF. The second immediate request returned busy as the fixed read-rate policy
requires. Native protocol facts and diagnostics never enter the public API.

Actual CGo Core at its required unprivileged identity collected the named check
through its fixed verified client and existing shared scheduler. Authenticated
JSON and original-JSON CLI agreed at pinned generations; services v1 retained
literal unknown health/enablement and existing status/summary shapes. Sixty-four
pinned cached reads across eight concurrent readers preserved the same result
and idle reader profile. This finite cohort is not a sustained load benchmark.

An owned stopped reader caused the one-second client timeout and original stale
facts/times; resume restored ready collection. Killing the owned reader retained
the endpoint interlock and produced stale native-error. Implicit replacement was
refused. After explicit reconciliation and removal of only the exact dead socket,
the same reviewed image restored evidence without restarting Core. Graceful
reader stop completed and every owned helper was reaped. Core never starts or
signals the helper or native daemon.

## Synthetic boundary and regression coverage

- One actual initialization case checks inherited groups, environment, open
  descriptors, ignored/blocked signals and hard resource limits. It runs before
  the expensive Go build and again in the full C suite.
- Twenty-seven native frame/stream cases cover synchronized/unsynchronized data,
  malformed operation/header/ranges/counts, non-finite values, ignored padding,
  fragmentation, extra/truncated/empty data, a stalled peer and actual rights.
- Twelve caller-frame cases and seven confinement attempts cover refusal without
  widening promises. The latter attempt root regain, pathname access, internet
  socket creation, fork, exec, hidden Unix reconnect and descriptor send. These
  are selected probes, not every forbidden syscall or a clock/PF write test.
- Eight owned startup metadata faults and three wrong Core startup identities
  were refused. Three production argument/entry identity cases returned exactly
  silent exit one.
- Six synthetic native faults after a valid synchronized observation—wrong
  operation, length, duplicate, EOF, stall and actually sent right—left original
  stale result/timestamps, stopped the reader and required owned cleanup.
  A separate actually sent caller right was refused before any native request.
- Native client/cache Test/Fuzz seeds and the formatter regression passed,
  including actual multi-right reception, leak checks and owned-subprocess descriptor exhaustion. The Darwin
  ancillary compatibility implementation is excluded from native OpenBSD builds.
  Existing native startup/management/CLI suites also passed in full.

All 14 required composition groups passed. Owned
exec.Cmd/fork handles alone authorize signals; discovered census IDs are read-only
observations. Product code accepts no diagnostic/test mode or endpoint override.

## Failed attempts and startup repair

Native attempts 1 and 2 at signed `a8714d8b49a332c98077655f736b113be870a2b0`
failed during preparation on SSH banner timeout. They executed no component
qualification and remain unqualified. Preparation now has a bounded 15-second
connection window without replay/retry; baseline/probe policy is restored.
Failure-only private diagnostics cannot turn a failure into success.

Attempt 3 at signed `b1ce78e5be71dd96ba6930679a9d45e4156993ea` passed the
prior suites, native client/cache tests and 27/12/7 C cases, then failed actual
reader startup. It remains unqualified. A diagnostic-only build initially failed
from fixture include ordering. Subsequent original and line-instrumented private
runs identified the failing signal-reset loop before serving; neither is
qualification evidence. OpenBSD reserves SIGTHR for libc thread cancellation and
rejects changing its disposition. The repaired initializer excludes that reserved
signal alongside uncatchable signals. The added child initialization regression
and actual reader startup passed in the complete final attempt. No privilege,
pledge, framing, product deadline or preservation gate was relaxed.

Attempt 4 at signed `26e80b7e6e594c652a8d16f7c7493f927278c72f` passed
actual reader identity/pledge/unveil startup, then failed the idle descriptor
assertion. It remains unqualified. The fixture parsed plain integer FD fields
but OpenBSD fstat appends an asterisk directly to socket FD fields. The repaired
strict counter includes those markers, rejects malformed/duplicate census rows,
and passes both portable and mandatory native synthetic formatter regression.
The unchanged product reader then passed the actual five-FD assertion in the
complete final attempt. Idle sampling waits for bounded cache quiescence before
its single census; it does not retry failed descriptor assertions.

Fixture failures now report only fixed phase/source-line assertions, and failed
readiness cleans up its actual owned child. All raw native outputs, identities,
process/socket inventories, credentials and diagnostic logs remain private.

## Candidate, inputs and preservation

The machine receipt lists all 164 selected source hashes,
release/signature/header/image/tool inputs and complete required group names.
Every selected source hash was checked against the actual executed full Git
revision and unchanged local file. Its SSH signature and all contributor DCOs
were verified. A later evidence-only head or merge does not become a new native
execution; it must retain identical selected blobs to reference this receipt.

The owned disposable OpenBSD 7.9 AMD64 profile used the pinned base, QEMU/TCG,
compiler and Go SDK without host mounts, bridges or public network access.
The public bootstrap key was rejected after ephemeral-key rotation. Configuration,
PF rules, forwarding settings, started services and ntpd-file snapshots were
unchanged; route topology was unchanged. Fixture-only image/socket/state setup
and exact owned cleanup are declared outside measured preservation assertions.
The receipt was written only after owned VM teardown and immutable base hash
verification. This is preservation evidence, not traffic forwarding measurement.

Local `make check lint test secrets go-check` passed with 96 foundation tests,
Go with/without CGo and OpenBSD cross-builds. The unchanged product Go paths also
passed race checks and ten bounded fuzz targets in this delivery. Native compiler,
runtime suites and confinement establish only the profile/cases recorded here.

## Remaining acceptance

Real synchronized/sensor/median branches were unavailable and not forced.
Credential-matching native endpoint replacement, exhaustive confinement and
sustained descriptor/connect pressure remain unqualified. Fixed buffers, rate
limits and idle descriptors do not establish maximum RSS, CPU, hardware p95 or
combined M1 budgets. This candidate did not run dual-stack forwarding peers.
Independent Conformance and Console/browser/accessibility acceptance, packaged
identities/service startup/reboot recovery, configured intent and the other
service predicates remain separate work. Existing services health/enablement
stay unknown; this check does not make the appliance ready for lab cutover.
