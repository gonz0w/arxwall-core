# M1 reaped-child resource pilot — 2026-10-18

Status: scoped native calibration and pilot pass at the named candidate. Resource
acceptance and full M1 remain open. Scope: grouped prerequisite research within
Conformance #18, without new child issues. Requirements: M1-007/009, PERF-01,
LIMIT-01, BUILD-01, NOCHANGE-01. See the [Test Design](../../testing/M1-resource-pilot.md)
and [sanitized receipt](reaped-child-resource-pilot-conformance-2026-10-18.json).
The [historical process-only receipt](resource-pilot-conformance-2026-10-18.md)
remains bound to its original candidates; these runs are not a controlled comparison.

The executed Conformance source is signed/DCO `8d6eeeeb6e1132151aeb51dacec80899ad91d1d6`,
with maintainer-merged Core `1f5efd43bc7ec1b163be6b427145720f0742a215` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199`. All 351 selected source blobs (148 Core, 41 Console,
162 Conformance) match their committed and current contents before and after
execution. GitHub verifies both product merge signatures; trusted SSH signatures
and DCO trailers verify the Conformance source and subsequent evidence-only
commit. Evidence changes do not relabel the executed source.

## Calibration

The first-party base C oracle passed its existing RSS/page-touch, live/joined
thread, RUSAGE_SELF, owned ps/RSS, reaping and five authority refusal checks.
The new fixed child calibration passed all five assertions and eight additional
authority/argument refusals. Only that disposable fork/wait calibration uses the
base proc pledge promise; v1 and v2 PID readers retain stdio/ps. Ordinary v1
meter output and all prior native PF gates retain their scope.

One owned child consumed 100,000 us before holding at the bounded
release pipe. Same-birth live child reads bracketed the parent sample, whose
child CPU increment was exactly 0 us. Exact successful
wait4 reaping returned 100,000 us user+system CPU, matching the
parent's reaped-child delta of 100,000 us exactly.
Independent RUSAGE_CHILDREN bracket values were [100000, 100000, 100000] us.
The reaped PID refused a query. The child had no descendants; arbitrary process
trees and live/unreaped-child accounting are not established by this calibration.
The public calibration excludes its private identity/resource sample.

## Measurements

The owned profile is OpenBSD 7.9 AMD64 on QEMU 11.1.1 TCG, four emulated vCPUs,
4096 MiB, restricted user networking/loopback SSH and no host mounts. Host context
is Mac17,7, eighteen physical/logical cores, 128 GiB and macOS 27.0, with load
not isolated. These values do not establish appliance throughput or physical
AMD64 resource budgets. The fixture has 4 interfaces, 4 addresses,
8 IPv4 and 14 IPv6 routes, without a labelled-rule listener,
512-rule population or sixty-minute history. It is not the declared small/stress profile.

| Metric | Observed smoke-fixture result | Proposed PRD goal, for context |
|---|---|---|
| Combined current warm RSS | 31,277,056 bytes / 29.828 MiB | At most 128 MiB |
| Process-only idle CPU | 1.4858–1.4864% of one core | Less than 1% |
| Process plus reaped-child accounting ratio | 2.2254–2.2262% of one core | Less than 1%; exact boundary accounting still open |
| Full cached page p95, ten readers | 131.363 ms | Below 250 ms |
| Fragment cached page p95, ten readers | 92.568 ms | Below 250 ms |

Above-goal CPU is retained without changing the target or diagnosing a physical
performance cause. The functional pilot pass is not a passing resource-budget
verdict. RSS/page results against nominal goals do not qualify the declared fixture.

| Owned role | Warm RSS bytes | Process CPU us | Reaped-child CPU us | Accounted sum us | Accounted one-core ratio |
|---|---:|---:|---:|---:|---:|
| core | 11,501,568 | 4,400,000 | 2,220,000 | 6,620,000 | 2.2055–2.2061% |
| console | 14,610,432 | 20,000 | 0 | 20,000 | 0.0066–0.0067% |
| pf-helper | 5,165,056 | 40,000 | 0 | 40,000 | 0.0133–0.0134% |

The controller makes no HTTP requests, refreshes or process scans during the
five-minute monotonic wait; normal periodic collection continues. Same-birth
samples retain all six expected IDs and nondecreasing process/child counters.
Command brackets give outward timing ratios for the measured counters, with
separate process and accounted aggregates. The same Core epoch advances by
30 publications, followed by independent native/API/CLI/Console recovery.

Reaped-child accounting can include work performed before the start sample but
reaped during measurement, or omit live/unreaped work at the end. These ratios
therefore do not bound all CPU work performed inside the wall interval and do
not establish a complete management CPU budget. Other services, OS and checker
activity remain excluded. Current RSS is a sequential long-lived-process sum
after warmup, not simultaneous peak, transient child peak, PSS or deduplicated memory.

| Mode | Requests | Minimum ms | p50 ms | p95 ms | Maximum ms |
|---|---:|---:|---:|---:|---:|
| full | 200 | 18.194 | 72.683 | 131.363 | 185.723 |
| fragment | 200 | 13.201 | 54.066 | 92.568 | 121.898 |

Ten separate authenticated sessions each make one unmeasured warmup and twenty
measured pinned access requests per full/fragment mode. All 400 durations are
retained; Python independently recomputes every nearest-rank statistic and CPU
ratio/sum. There are no retries, dropped failures or trimmed samples. Fresh TCP,
loopback, no compression and complete bounded response bodies apply. Login and
subsequent fact assertions are excluded from durations; exact selected facts,
times, generation, mode and bracketed freshness remain mandatory. This is one
finite closed-loop cohort per mode, without browser/TLS/WAN/render timing.

## Validation and remaining acceptance

The complete native run passed 186 independent Test/Fuzz seed groups,
nineteen ordinary reads, eighteen ordinary PF gates and twenty-one extended
pilot gates. Existing oracles, calibration, root refusals and all PF denial,
pressure, confinement, failure/recovery, expiry and cleanup gates remain mandatory.
Host foundation (98 Python tests), CGo/pure-Go/cross-build, race and ten bounded
fuzz targets passed. Native fuzz runs seeds; Core startup suites compile only.
Final evidence-head CI is required before review readiness.

Configuration, active PF rules, forwarding settings, route topology and services
remain unchanged. Bootstrap credentials were revoked, owned processes/listeners/
state cleaned, the VM terminated, its base image preserved and every selected
source verified. Raw diagnostics, PIDs/birth identities, credentials, native
inventories, absolute sample rows and HTTP bodies stay private.

This candidate passed on its first complete native attempt. The earlier
process-only pilot's failed attempts remain in its historical receipt.
Conformance #18 keeps its #17 delivery dependency and both unchecked benchmark
criteria. Declared small/stress, exact interval-boundary/transient-peak accounting,
sustained pressure, combined additional helpers, physical hardware, forwarding
under load, browser, installed-service and full M1 acceptance remain open.
No product endpoint, runtime dependency, installed service, host-clock or live-lab change.
