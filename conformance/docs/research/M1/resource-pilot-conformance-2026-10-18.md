# M1 owned resource pilot qualification — 2026-10-18

Status: scoped native pilot passes at the named third candidate. The VM idle
process CPU result exceeds the proposed target; broader Conformance #18 and
M1 qualification remain open.
Scope: prerequisite research in Conformance #18; no new child issue. The
[Test Design](../../testing/M1-resource-pilot.md) and
[sanitized machine receipt](resource-pilot-conformance-2026-10-18.json) record
M1-007/009, PERF-01, LIMIT-01, BUILD-01 and NOCHANGE-01.

The native execution uses signed/DCO Conformance
`482d78c656dd7b7d70d0554a8e3e1c02861f6fbc`, maintainer-merged Core
`1f5efd43bc7ec1b163be6b427145720f0742a215` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199`. All 351 selected source blobs
(Core 148, Console 41, Conformance 162) match their committed candidate and
current contents before and after execution. GitHub verifies both product merge
signatures; the Conformance source and evidence follow-up have verified trusted
SSH signatures and author DCO trailers. The follow-up changes documentation only;
it does not relabel the executed source candidate.

The profile is the owned OpenBSD 7.9 AMD64 QEMU 11.1.1 TCG snapshot, four emulated
vCPUs and 4096 MiB, with restricted user networking, loopback SSH and no host
mounts. Non-identifying host context is recorded in the receipt; host workload
is not isolated. These measurements cannot establish physical AMD64 throughput
or appliance budget support.

## Measurements

| Metric | Observed smoke-fixture result | Proposed PRD goal, for context |
|---|---|---|
| Combined current warm RSS | 30,949,376 bytes / 29.516 MiB | At most 128 MiB |
| Five-minute long-lived process CPU | 15,854–15,861 ppm / 1.5854–1.5861% of one core | Less than 1% of one core |
| Full cached page p95, ten readers | 124.939 ms | Below 250 ms |
| Fragment cached page p95, ten readers | 130.195 ms | Below 250 ms |

The CPU result is **above the proposed target**, even before transient collector
children are counted. It is retained unchanged; there is no passing CPU-budget
verdict, target adjustment or claim that a specific cause has been identified.
RSS and page p95 are below the nominal goals on this smoke fixture; neither is
qualification of the declared small/stress fixture or physical hardware.

| Owned process | Current warm RSS | Observed five-minute CPU delta | One-core CPU range |
|---|---:|---:|---:|
| Core | 11,329,536 bytes | 4,620,000 us | 1.5389–1.5394% |
| Console | 14,651,392 bytes | 50,000 us | 0.0166–0.0167% |
| Aggregate PF fixture helper | 4,968,448 bytes | 90,000 us | 0.0299–0.0300% |

The role intervals range from 300.076370 to 300.204300 seconds; thirty new
publications retain the same Core epoch. The current handles are metered after
the original functional profile's Core/helper restarts. The actual selected
fixture has four interfaces, four addresses, eight IPv4 routes and fourteen
IPv6 routes, with no labelled-rule listener or sixty-minute warmed history.
The host is a Mac17,7, eighteen physical/logical cores, 128 GiB RAM and macOS
27.0; its load is not isolated. Guest/platform inputs are bound in the receipt.

| Mode | Measured requests | Minimum | p50 | p95 | Maximum |
|---|---:|---:|---:|---:|---:|
| Full page | 200 | 18.222 ms | 69.478 ms | 124.939 ms | 147.590 ms |
| Workspace fragment | 200 | 26.775 ms | 75.031 ms | 130.195 ms | 203.240 ms |

Ten authenticated sessions each make one unmeasured warmup then twenty measured
pinned `/access` GETs per full/fragment mode. All 400 complete request durations
remain in the receipt and independently recompute the nearest-rank minimum,
p50, p95 and maximum. No failed request is dropped or retried. The client uses
fresh TCP connections, no compression, loopback and complete bounded bodies;
authentication and subsequent fact assertions are excluded from each duration.
Exact selected PF facts/times/generation, mode and permitted freshness are
required. This is one finite closed-loop cohort per mode, without browser/TLS/
WAN/client-render timing or a claim about simultaneous kernel service.

Warm RSS is each actual owned process's current native RSS after reader warmup,
sampled sequentially and summed. It is not a simultaneous peak, PSS or deduplicated
physical footprint. The aggregate PF helper is the existing dropped Go
fixture executable, not an installed daemon.

During the five-minute monotonic idle wait there are no controller HTTP requests,
refreshes or process scans. Core's normal periodic collection continues. Both
meter snapshots retain exact private birth identity and six expected IDs;
separate/total CPU never decrease. Command brackets give outward elapsed bounds
for each observed process CPU delta, reported in parts per million of one core.
These are bounds from command timing, not statistical confidence or kernel
accounting precision guarantees. CPU includes each process's threads, but excludes
transient collector children, other OS/services and the checker. This pilot
therefore cannot clear a total management CPU budget. Same-epoch publication
advance and fresh independent native/API/CLI/Console recovery are required.

## Validation and preservation

The third complete run passes all **185 independent component Test/Fuzz seed
groups, nineteen ordinary read checks, eighteen ordinary PF checks and twenty-one
extended pilot PF checks**. The pilot retains all eighteen original PF checks;
the new measurement phase follows restart/expiry and precedes final cleanup.
Host foundation, 97 Python tests, CGo/pure-Go/cross-build, race and ten bounded
fuzz targets pass. Native fuzz runs seed corpora; Core startup suites compile
only in this profile. All three PR CI jobs pass at the executed source candidate; final evidence-head
CI is required before review readiness.

The independent native meter page-touch/thread/process/RUSAGE calibration,
owned base sleep ps/RSS bracket, exact reaping/reaped-PID refusal and five
additional authority/argument refusals remain mandatory, as do kernel/counter
oracles. Both original PF composition and the extended pilot retain every
prior PF denial, pressure, sandbox, outage/recovery, expiry and owned cleanup gate.
Only the extended run adds measurements; normal profiles keep their scope.

Configuration, active PF rules, forwarding settings, route topology and services
remain unchanged. Native route counters may differ; route topology is
independently unchanged.
Bootstrap credentials are revoked, owned product processes/listeners/state are
cleaned, the VM is terminated, the base image is unchanged and source closure is
verified. Raw diagnostics, credentials, PIDs/birth identities, absolute sample
rows, process records, interface/address/route inventories and HTTP bodies are
excluded from the public receipt.

## Failed first attempt

The first complete attempt at Conformance
`0dfeb2555a444a40e708b2fc7f33d1b3c47564c7` passed 184 independent component
Test/Fuzz seed groups, nineteen ordinary reads and eighteen PF checks, then
failed `resource-pilot-ten-reader-full-and-fragment-cached-pages` before CPU
measurement. Its exact failed mode/request distinction was not recorded. Source
review found that the new harness omitted `HX-Target: workspace`, which guarantees
that a fragment request receives a full-page fallback and fails the mode check.
The corrected candidate reuses the established client fragment helper, requires
the workspace response header/structure, and adds full/fragment diagnostic stages.
The request regression now models the real header contract and rejects omitted
markers. Its actual-clock fixture also uses relative timestamps rather than
assuming the published example date precedes execution.

No assertion, duration, request count or failure policy was weakened. The first
attempt remains unqualified with no published partial performance numbers;
configuration/PF/forwarding/topology/service preservation, bootstrap revocation,
VM teardown, base integrity and source closure passed. The third complete native run
uses the corrected signed candidate; this report does not silently
upgrade the failed candidate or claim an unrecorded first-mode distinction.

## Unqualified second attempt and comparison correction

The second complete attempt at Conformance
`435cd5185991f836f05d192445d5ab59c8ed64bd` passed the 184 component groups,
nineteen ordinary reads and eighteen ordinary PF checks. It reached the later
`pf-helper-concurrent-mixed-requests-closure-and-restoration` check after the
interleaved measurement phase, then failed its final pinned-view comparison.
The original diagnostic did not retain the exact API/CLI/HTML subcondition, so
this report does not assign that failure a proven request-level cause. No partial
performance numbers are published. Preservation, bootstrap revocation, source
closure, base integrity and owned VM teardown pass.

The next candidate keeps all eighteen PF assertions, moves the five-minute
experiment after the original restart/expiry test and before final shutdown, and
meters the current owned Core/Console/helper handles. It no longer interleaves a
long measurement with the finite pinned-pressure cohort. Fixed API/CLI/HTML stages
and HTTP statuses provide more precise failure diagnostics without private data.

A deterministic regression separately demonstrates a comparison weakness: a
legitimately stale HTML response can follow a still-ready API read across the
thirty-second boundary. PF HTML now uses the actual request-time bracket for
freshness, while preserving exact selected facts, timestamps, errors and missing
state. The regression rejects unearned stale state, recent failed facts promoted
to ready, and missing facts converted to stale or zero. These corrections do not
prove an unrecorded earlier request cause or exhaustive fixture race freedom;
the third complete native execution qualifies only its named corrected candidate.

## Remaining acceptance

Conformance #18 retains its #17 delivery dependency and both broader criteria.
The smoke fixture does not instantiate 8 interfaces, 64 addresses, 256 routes,
512 labelled counters or sixty-minute warmed history; neither declared small nor
stress profile is qualified. Transient-child/peak accounting, sustained
adversarial workloads, physical AMD64 budgets, forwarding under resource load,
other pages/browser engines, installation/reboot and full M1 remain open.
No product endpoint, dependency, privilege, policy or recovery change, installed
service, host clock mutation or live gateway/NAS/compute use is added.
