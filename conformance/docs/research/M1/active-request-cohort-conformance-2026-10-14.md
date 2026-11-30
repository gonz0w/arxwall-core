# Active collection refresh and pinned read evidence

Date: 2026-10-14, America/Denver. Result: scoped native pass.
[Machine receipt](active-request-cohort-conformance-2026-10-14.json),
[Test Design](../../testing/M1-active-request-cohort.md),
[Conformance PR #92](https://github.com/gonz0w/arxwall-conformance/pull/92).
Tracks Conformance #17 and Core #43; broad acceptance and full M1 remain open.

| Repository | Executed candidate | Selected source inputs |
|---|---|---|
| Core | `3ac4e2426688a0cf8f89fe16c02e0975bb7589c3` | 169 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `df23d61914df9505172ca20787794f05bfa7f083` | 145 |

Qualification executed this signed clean Conformance candidate, with all
352 selected source blobs matching their named Git revision
and current bytes before/after execution. The subsequent signed evidence-only
follow-up changes no selected source and does not upgrade the native candidate.
Historical receipts retain their own scope and revisions. Signature/DCO verified.

The first candidate `83a76b52c4c86e1a99b339215d641f185f564364` failed
an existing fifth public worker case at the combined owned-installation gate,
before the new cohort. Its precise failed substep was not isolated. All 155
native component groups, ordinary reads, standalone workers, source/native
preservation, owned teardown and immutable base-image gates passed, but the
candidate remains unqualified. Its private report is preserved.

Source review found the PF/rule controller rejected any legitimate refresh
throttle rather than honoring the existing public budget. The repair reuses the
existing independently tested history-controller pacing: only a versioned refresh
throttle with a valid one/two-second delay may cause another explicit request,
at most three total requests under a six-second outer bound. Transport failures,
other refusals, malformed/exhausted results still fail. Separate pause/image/
listener/journal/resume/running/refresh diagnostics identify future failures.
This addresses a known driver assumption; it does not retroactively establish
throttling as the exact first cause. Cohort POSTs remain exactly 24 single-attempt
requests with their unchanged one-second bound, and no injected fault or acceptance
assertion is retried. A complete fresh native profile, rather than borrowed first
attempt outcomes, qualifies the repaired candidate.

The second candidate `3a62bed956208eadaec693aecb024b543ca7b46c` failed
the fourth public worker case's Core-pause precondition before the cohort. The
inner pause observation was not isolated. All 156 independent component groups,
ordinary reads, standalone workers, source/native preservation, VM teardown and
immutable base gates passed, but this candidate also remains unqualified.
Source review exposed a running-child-snapshot/SIGSTOP race in one-shot pause
acquisition. The final repair acquires a corroborated owned childless stop within
20 seconds, waiting for valid preexisting children or resuming that same Core
after a raced child and letting it finish naturally. It never signals discovered
children. Invalid snapshots/authority, failed signals and deadlines fail closed;
state transitions and idempotent cleanup resume are independently corroborated
within three seconds. Precise internal stages and forced-interleaving tests
cover races, invalid observations, failed signals and cancellation. These are
pre-injection readiness attempts, not retries of an injected fault, cohort,
worker witness or recovery assertion. Both original failed attempts are retained.

## Results

All 160 independent native Test/Fuzz
seed groups, 19 ordinary read,
33 public rule and
10 standalone worker checks passed.
Host foundation, 75 Python tests, Go/pure-Go/vet, race, eight bounded fuzz targets,
secret scanning and OpenBSD cross-builds passed. Native mutation fuzz and borrowed
Core assertions are not claimed. Core preparation and compiled startup inputs
are reused independently of its test assertions.

The disposable OpenBSD 7.9 AMD64 guest had four virtual CPUs and 4096 MiB under
QEMU 11.1.1 TCG on ARM64. It used an isolated user network with restricted loopback
SSH and no host mounts. This is functional emulation evidence, not an appliance
or proposed CPU/RSS/p95 budget result. No live gateway, NAS or compute host changed.

Before the fault, actual successful native rule facts were bracketed in temporal
order by numbered pfctl observations. The healthy owned listener was drained
before final retained selection. All three actual limit-one cursor pages were
selected and matched the complete native predecessor rows, scope, scanned count,
section status/count and fact/attempt times. An owned idle Core pause was
corroborated by numeric identity, stopped state and absent direct children.
With reserved workers absent, the existing hash-verified fixed fixture 1 was
installed; 3.5 seconds while paused allowed at least two refresh tokens to
accumulate. No HTTP ran while paused. Resume and authenticated refresh launched
the actual supervisor and the controlled closed-output stalled leaf.

Native process and /dev/pf-filtered descriptor observations required exactly
one supervisor and its one leaf, exact reserved real/effective identity, matching
read-only PF FD 3 roles and leaf numeric descriptors 0/2/3. These discovered
identities authorize passive checks only. The leaf holds a PF handle and stalls;
it does not run the normal collector or execute a PF ioctl.

| Actual request outcome | Count |
|---|---|
| Authenticated refresh POSTs | 24 |
| Accepted, version 1/result coalesced | 5 |
| Explicit refresh_throttled with Retry-After 2 | 19 |
| Pinned cursor-page reads | 8 |
| Distinct selected pages read | 3 |

All 32 controller goroutines reported ready before one release. All requests
completed and were joined within the one-second bound. Both refresh outcomes
occurred and their counts sum to 24. No scheduled result, busy response, closure,
transport error, missing response or timeout was accepted. The exact mix depends
on the existing token bucket; the supervisor's three-second deadline was unchanged.

Every GET retained the exact generation, native row/counters, cursor/offset/
limit/total, scope/scanned/count, attempt/fact times and generation start/completion/
routing table. Each reported collecting true and stopped false, ordered request
time and honest ready/stale age. The same independently identified single
supervisor/leaf and read-only PF roles were rechecked after every request joined,
immediately before the existing listener fault. A replaced/completed worker or
newly scheduled accepted request could not pass these checks. This is evidence
at the bracket observations, not a continuous process census or simultaneous
handler/socket residency claim.

The controller then SIGKILLed/reaped only its independently owned listener and
observed the same live supervisor reparented to init with the same leaf and PF
roles. Natural supervisor cleanup resolved both without controller signals to
discovered PIDs. Exact native absence observations, the same safe failed journal
inode, honest retained native facts/times and refused restart after socket
removal passed. Selected API/CLI/full/fragment Console and every limit-one page
agreed, including immutable prior selections and honest read-time freshness.

Explicit root-only disposable reconciliation occurred only after corroborated
idle Core pause and resolved actors: exclusive safe no-follow lock/authority/
regular/single-link/same-inode/byte checks retained the original failed journal
intact in the fixed dispatch archive and created a distinct empty state with
O_EXCL. Original actual worker restoration/hash, fresh native counter brackets,
same-Core public/page recovery, failed-selection immutability and final archive
hash passed. This adds no product reset or automatic replacement.

All prior 192 wrong-peer denials, eight actual admission failure/send/closure
rows, five public worker failures, ten standalone worker checks, fourteen intact
failure archives, original images, authentication/selector/expiry/owned shutdown
checks and native authority/argument/pipe/rights preflights passed. Native
configuration, PF rules, forwarding sysctls and started-service snapshots were
unchanged; route topology remained unchanged while mutable route Ref/Use values
were excluded from the topology comparison. Source closure, bootstrap key
rejection, owned VM teardown and immutable base-image checks passed. Private raw
credentials, process/vnode/descriptor inventories and diagnostics remain ignored.

## Limits

This finite cohort qualifies coalescing/throttling and immutable reads during the
trusted fixed dispatch, followed by bounded owned failure and recovery. It does
not establish sustained requests, fairness, CPU/RSS/p95/hardware budgets,
continuously active collection with wrong peers, normal collector/PF ioctl
interruption, exhaustive confinement, escaped hostile descendants, forwarding
for this cohort, functional service health, real-browser/accessibility/install
or full M1. Historical aggregate-PF/resource/service/forwarding profiles were not
rerun here, and their original candidate receipts are unchanged. Both broad
parent acceptance criteria remain open.
