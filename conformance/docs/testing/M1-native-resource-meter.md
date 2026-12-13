# M1 independent native process-resource metering

Status: scoped native prerequisite qualification passed at the exact candidates in the
[native evidence](../research/M1/native-resource-meter-conformance-2026-10-13.md).
Scope: Conformance #83, prerequisite research child of Conformance #18.
Requirements: M1-007/009; LIMIT-01, PERF-01, BUILD-01 and NOCHANGE-01.
Design: Core M1 PRD/EDD/Test Design and its proposed resource budgets.

Conformance #18's benchmark delivery remains blocked by #17. This independent
meter research establishes trustworthy native inputs for a future declared
benchmark; it neither executes the complete small/stress fixture nor closes
that dependency or any performance budget.

The first-party C oracle compiles against actual OpenBSD 7.9 AMD64 headers with
base cc and base pthread. It imports no Core code. Root-only invocation accepts
one canonical positive PID from a known owned process handle, or fixed selftest.
After stdio/ps pledge, KERN_PROC_PID must return exactly one native-sized record
with matching PID, valid resource fields and a live/non-stopped/non-traced process.
Unsupported/missing/exiting data fails without fabricated zero values or raw
diagnostics. Page size must be the actual 4096 bytes of this AMD64 profile.

Bounded typed JSON contains version/kind, private process start identity, six
real/effective/saved UID/GID values, current RSS pages/page bytes/bytes, separate
process user/system CPU microseconds, their total and live state. No PID, pointer,
command, arguments, environment or raw process row is exported. Start identity is
for private sample comparison and is excluded from public receipts. CPU is the
process aggregate, including threads; no decayed ps percentage is substituted.
RSS is current per-process resident memory, not peak RSS, PSS, child aggregation
or deduplicated shared physical memory.

The mandatory native selftest reads its identity/resources, touches every native
page in a fixed 8 MiB allocation and observes at least 4 MiB RSS growth. A joined
pthread worker burns until RUSAGE_THREAD CPU increases by at least 100,000 us,
with a two-second monotonic wall bound. Process CPU growth must include the live
worker within 1,000 us rounding tolerance, and remain nondecreasing after joining
it. Atomic ready/alive/release markers and a bounded wait establish that the live
sample precedes worker exit. The resulting KERN_PROC CPU sample must
fall between independent before/after RUSAGE_SELF CPU reads. Start identity remains
exact. The actual page/touch/growth/thread/process/bracket values qualify this
controlled fixture calibration; they are never a product benchmark result.

An owned root base sleep process is sampled after brief warmup. Fixed native
`ps -p PID -o rss=` brackets the oracle; its KiB readings converted to bytes must
contain the native current RSS value. Complete typed zero CPU is valid for this
idle process. Only the shell's owned child receives SIGTERM, with exact status
143 reaping required. Querying that same reaped PID must return exit one with
empty output/diagnostics. The fixture has bounded execution and an owned cleanup
trap. Five additional native unprivileged/zero-PID/noncanonical-PID/unknown/
extra-argument calls must each refuse with exit one and empty diagnostics.

Actual owned Core, Console and aggregate PF helper each receive two root oracle
reads separated by 100 ms. Exact expected six UID/GID values are 32767 for Core/
Console and 32766 for the helper. Each pair requires unchanged start identity and
native page units, plus nondecreasing user/system/total CPU. Every frame requires
complete unique keys, native integer ranges, RSS page multiplication and CPU sum
consistency. Missing/null/bool/fraction/scientific/negative/overflow, extra fields
or a replaced/decreasing sample cannot create a valid interval. Complete numeric
zero remains distinguishable from missing. No role metrics or birth identities
are published by this applicability gate; no CPU percentage or memory/latency
budget is calculated.

The new gate `owned-core-console-pf-resource-meter-identity-and-monotonic-snapshots`
follows native PF/API/CLI/Console parity. The strict eighteen-check kind is
`independent-pf-resource-meter-held-session-kill-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
All seventeen prior PF behavior gates remain mandatory. Native receipt promotion
also requires resource selftest, owned ps/RSS/reaping/reaped-refusal and authority
refusals; omitting a gate or relabelling historical evidence cannot qualify.

Run `make check lint test secrets go-check go-race go-fuzz`, freeze clean signed
Core/Console/Conformance source closures, and run `make native-read`. Require all
native independent Test/Fuzz seed groups, all [ordinary checks](M1-traffic-window.md),
eighteen PF gates,
existing kernel/counter oracle preflight/refusals and checker/controller authority
refusals, observation/config preservation, bootstrap rejection, owned process/
listener cleanup, VM teardown, base integrity and unchanged selected inputs.
Record the actual oracle, base cc/libc/pthread, resource/thread/sysctl/proc/time
headers and native tool/kernel hashes. Publish only sanitized calibration values,
assertions and exact candidates after teardown; raw sample identities stay private.

This does not benchmark the declared 8-interface/64-address/256-route/512-rule/
60-minute fixture, combined peak/transient-child RSS, five-minute idle CPU,
ten-reader cached-page p95, sustained stress, hardware throughput, forwarding,
active-worker interruption, exhaustive confinement, browser or full M1. Base
pthread is a disposable test-fixture dependency, not a product runtime addition.
No policy/configuration/service/live gateway/NAS/compute changes. Conformance #18
retains its dependency and both broader unchecked benchmark criteria.

Primary interpretation guidance: [sysctl.h](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h),
[kernel process accounting](https://github.com/openbsd/src/blob/master/sys/kern/kern_sysctl.c),
[kernel resource accounting](https://github.com/openbsd/src/blob/master/sys/kern/kern_resource.c),
[getrusage(2)](https://man.openbsd.org/getrusage.2). Actual guest headers/execution
establish this candidate's scope; upstream source alone does not.

The separate opt-in [resource pilot](M1-resource-pilot.md) now consumes these
calibrated inputs for owned smoke-fixture RSS, five-minute process CPU and
ten-reader cached-page measurements. Its candidate-specific receipt and
limitations do not expand this original applicability gate or qualify #18.
