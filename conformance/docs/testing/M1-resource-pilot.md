# M1 owned resource measurement pilot

Status: original process-only native pilot passed at its exact candidate in the
[historical evidence](../research/M1/resource-pilot-conformance-2026-10-18.md).
The grouped reaped-child extension passes at the exact candidate in its
[separate native receipt](../research/M1/reaped-child-resource-pilot-conformance-2026-10-18.md).
The historical VM CPU result exceeds the proposed goal; broader acceptance remains open.
Scope: prerequisite research within Conformance #18; no new child issues.
Trace: M1-007/009, PERF-01, LIMIT-01, BUILD-01, NOCHANGE-01; Core M1
PRD/EDD/TDD and the [native meter design](M1-native-resource-meter.md).

`make native-resources` explicitly runs the pinned OpenBSD 7.9 AMD64 guest on
QEMU 11.1.1 TCG, four emulated vCPUs and 4096 MiB, then disposes it. Existing
ordinary/read/PF checks and native meter calibration/authority checks remain
mandatory. The opt-in `arxwall-pf-check --resource-pilot` repeats all eighteen PF
checks. After the original restart/expiry case, the grouped experiment uses the
current owned Core/Console/helper handles, followed by final process/socket
cleanup. The five-minute wait stays outside the original finite pinned-pressure
cohort. Each metered process retains its own identity throughout measurement.
Normal `make native-read` and other composition profiles keep their scope.

Ten separate authenticated Console sessions (the original plus nine new ones)
get one unmeasured warmup each per mode. Ten barrier-released readers each make
20 sequential pinned `/access` GETs, first full HTML then fragments through the existing
client helper (`HX-Request: true`, `HX-Target: workspace`, same-origin context).
Fragments require the workspace response marker and exact fragment structure.
There are 200 measured requests per mode, no retries and no discarded failures.
The existing bounded first-party HTTP client uses loopback, fresh TCP connections,
no compression or proxy, six-second request timeout, complete body consumption,
no-store and credential non-disclosure checks. Authentication/login is excluded;
there is no browser, JavaScript, TLS, network/WAN or client rendering measurement.
The release barrier starts prepared readers; it does not assert simultaneous
kernel request service or model an open-loop arrival rate.

Elapsed request durations use Go's monotonic clock, through the complete body,
excluding subsequent fact assertions. Every response must be 200 HTML of the
requested full/fragment mode, with exact selected PF facts and timestamps,
generation and no executable script substitution. Freshness may project ready
or stale only as permitted at the request's wall-time bracket endpoints. Each
mode has a monotonic cohort interval. All 200 durations remain in the sanitized
receipt; Python independently sorts them and recomputes nearest-rank minimum,
p50, p95 and maximum. Per-reader percentiles are never averaged. A nonpositive,
missing/extra duration, any failed response or failed assertion refuses the run.

After the warm requests, root samples only actual owned Core, Console and
aggregate PF helper handles using the calibrated native meter. Sequential start
samples provide current per-process warm RSS; their sum is a sampled aggregate,
not a simultaneous peak, PSS or deduplicated shared-page footprint. The helper
is the existing dropped native Go test-fixture helper, not an installed service.

The controller makes no HTTP requests, refreshes or process scans during a fixed
five-minute monotonic wait; ordinary ten-second Core collection continues.
Sequential end samples require the same private birth identity, page units and
six expected UID/GID values, nondecreasing separate and total process CPU, and
complete frames. For each role, the elapsed interval is bracketed by the two
meter commands: lower = end-before minus start-after, upper = end-after minus
start-before. Outward microsecond rounding and a 300-to-360-second interval are
required. Observed process CPU deltas divided by these bounds give outward integer
parts per million of one core; the role bounds are summed. These bounds describe
command timing uncertainty for the reported native CPU counters, not statistical
confidence or a guarantee about kernel accounting quantization.

Process CPU includes threads of each named process. The opt-in pilot now uses a
separate version-2 native frame to read cumulative reaped-child CPU, with a new
strict receipt kind and a named process-and-reaped-child check. Ordinary v1
`make native-read` samples remain unchanged. Each role reports process user/system/
total, reaped-child delta and their accounted sum separately; both process-only
and accounted command-timing ratios and combined sums remain independently
recomputable. Missing/decreasing child counters, v1 substitution, native-range
overflow or a combined delta above the fixed arithmetic bound refuse the run.

The reaped-child delta is cumulative accounting transferred when a child is
waited for. It can include work performed before the start sample but reaped
during this interval, and exclude work of live or unreaped children at the end.
No process scans or controller activity are added inside the five-minute wait.
The command timing bounds describe ratios of these counters; they do not bound
all actual CPU work performed inside the wall interval. No complete management
CPU budget is claimed. Other services, OS and checker overhead remain excluded.
RSS is sampled at the start
of the idle interval after the reader warmup; there is no transient peak claim.
The controller records current generations just outside CPU sampling and requires
at least twenty publications with the same Core epoch, then fresh independent
native PF/API/CLI/Console recovery. This proves observed ongoing publication;
it is not an exhaustive collection-start ledger or proof of every interval.

Only scalar counts for the selected interfaces, addresses and IPv4/IPv6 routes,
role measurements and duration vectors are exported. This smoke fixture has no
labelled-rule listener, 512-rule population or sixty-minute history, and does not
instantiate the declared 8-interface/64-address/256-route small fixture or a stress
profile. Private PIDs/birth identities, absolute timing rows, names, addresses,
routes, credentials, raw process records and HTTP bodies stay out of receipts.

Require `make check lint test secrets go-check go-race go-fuzz`, clean signed/DCO
Core, Console and Conformance inputs, independent component tests/seeds,
all [ordinary read checks](M1-traffic-window.md), eighteen ordinary PF checks, twenty-one pilot PF checks,
controller/root refusals, calibrated meter/oracles, configuration/PF/forwarding/
topology/service preservation, bootstrap-key rejection, owned process/socket/state
cleanup, VM teardown, immutable base and all selected source inputs before a
candidate-specific pilot pass. No gate may be omitted or historical result
relabelled. Tests exercise arithmetic, exact percentile ranks, failed request
refusal, freshness/mode/fact substitution, accounting identity/interval failures,
receipt corruption, all inherited gates and isolated-repository import.

The PRD goals (128 MiB combined warm RSS, less than 1% one-core idle CPU over five
minutes, cached page p95 below 250 ms for ten readers) are proposed targets, not
support guarantees. Record measured values against those goals for context and
retain over-goal results without weakening the functional qualification. TCG on
this host is unsuitable for appliance throughput or physical AMD64 budget claims.
Conformance #18's delivery dependency on #17 and both broad benchmark criteria
remain open, as do declared small/stress, exact boundary/transient-peak accounting, sustained
adversarial workloads, physical hardware, forwarding under load, browser and full
M1 qualification. No installed service, host clock or live lab change is permitted.

## Reaped-child calibration and authority

Before the expensive product build, the opt-in resource experiment runs fixed
`child-selftest` on the independent native meter. Only that disposable calibration
mode adds the base `proc` pledge promise for fork/wait/signal; process reads and
`children PID` retain `stdio ps`. No product privilege or runtime dependency changes.
It creates exactly one owned pipe-controlled child, burns at least 100,000 us
RUSAGE_SELF CPU with a two-second monotonic deadline, then holds the live child
at a bounded pipe read. Live child samples bracket the parent sample with the
same owned child birth identity and nondecreasing CPU. The parent must keep its birth identity and
show zero child-counter increment. Parent release and exact successful wait4
reaping must transfer exactly the wait4 user+system CPU to the parent child
counter. Independent RUSAGE_CHILDREN reads bracket that value; the original
reaped PID must refuse a resource query. All failure branches kill/reap the
owned child; pipe reads are bounded to 2.5 seconds and the remote call to 15.
The child has no descendants; this calibration does not establish arbitrary
process-tree coverage or live/unreaped-child accounting.

Eight new unprivileged, malformed/canonical/zero, extra-argument and missing-PID
requests must refuse with exit one and empty output/diagnostics. Existing RSS/
thread/process calibration and five authority refusals remain mandatory.
Calibration has unique complete typed keys, exact counters/check order, native
integer bounds, root identities and independent bracket checks; raw identities
stay private. Its public receipt retains only whitelisted scalar calibration
values and assertions, never the private sample. Missing flags/calibration or
relabelled historical process-only evidence cannot qualify the new pilot.

Interpretation follows OpenBSD [sysctl.h](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h)
(`p_uctime` from process child rusage), [wait(2)](https://man.openbsd.org/wait.2)
and [getrusage(2)](https://man.openbsd.org/getrusage.2). Actual pinned guest headers,
base libraries and execution establish this scope; upstream source alone does not.
