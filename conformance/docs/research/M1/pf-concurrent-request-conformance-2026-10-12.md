# Independent concurrent aggregate PF request qualification

Date: 2026-10-12. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `edd7810327edf5710e24c97cdbab255712fe93ee` |

The [sanitized receipt](pf-concurrent-request-conformance-2026-10-12.json) binds
actual execution to 282 frozen source files: Core 134,
Console 38 and Conformance 110. Core/Console
merge signatures and Conformance SSH signature/author DCO were verified.
Current selected blobs matched committed source before and after qualification;
the evidence follow-up changes documentation only. Native startup paths are
normalized and build-info filenames retain only basenames. No credentials,
private paths, process identifiers, raw descriptor rows or inventories are published.

All 119 native independent Test/Fuzz seed groups,
19 ordinary and fourteen aggregate PF checks passed. Host foundation, Go build/
test/race and seven bounded fuzz targets passed (59 Python tests). Final native
test cross-compilation passed after adding the withheld-closure regression.
An initial sandboxed host test failed because the sandbox refused its existing
loopback HTTP listener; the complete host gate passed with required listener
access. No source fix or skipped test was needed for that environment restriction.
Native fuzz executed seed corpora; Core startup suites compiled only. Historical
receipts retain their original candidates and scope. Relabelled historical or
partial lists cannot qualify the strict current receipt.

Actual Core/CLI/helper compilation used CGo on OpenBSD 7.9 AMD64 with Go 1.27.1
and base cc. Verified pure-Go Console/checker/component executables actually ran
on that kernel. QEMU TCG on the ARM64 host used four CPUs and 4096 MiB without
host mounts. Product helper policy, socket modes/configuration and runtime
dependencies were unchanged. Only the test-owned disposable guest was exercised;
no live gateway/NAS/compute or installed service was touched.

Every fixed cohort process verified real/effective UID/GID 32767 and an exactly
empty supplementary group set. Eight live seqpacket handles were connected within
one shared one-second setup bound before any packet write. Eight goroutines then
awaited a shared release barrier. Four fixed native pf-status requests alternated
with four malformed requests: unsupported version, duplicate version, injection-like
operation and empty object. Eight cohorts completed, for 64 exchanges (32 reads,
32 denials). The receipt records fixed counts and passed budgets rather than
exporting private frames or precise per-request timings.

All eight exchanges shared one two-second post-release deadline for a complete
single-record no-ancillary write, expected canonical reply and actual server EOF.
Ready replies contained exactly version one, ready, enabled bool and uint64 state
count. Denials contained only version one and invalid-request. Re-encoding rejected
missing/null/extra/duplicate/wrong-type or noncanonical fields. Counts may change
between kernel reads; these cohorts qualify shape and completion. Independent
native/public fact parity is established separately by the mandatory native bracket.
No active exchange assertion was retried. Client timeout/error, partial write,
ancillary, truncation, unknown flags, extra record, early EOF or a substituted frame
would fail. Actual EOF requires zero data/control and permits only the receive
input flags preserved by OpenBSD, never MSG_EOR. Results are drained before client
handles close, so client closure cannot supply a successful EOF proof.

The native owned transport oracle required all eight actual connections and
packets before any reply, excluding serial request/response implementations.
Canonical replies/EOF passed; substituted frames, extra records and valid replies
with withheld server closure failed as expected. These substitutes qualify the
independent oracle, while all cohorts separately exercised the actual product
helper. The earlier native malformed/peer/EOF regressions remained mandatory.

After every cohort a healthy authorized fixed read and exact fstat descriptor-slot
restoration within two seconds passed. Native ps observed the same owned real/
effective UID/GID 32766 helper without direct children before every snapshot.
The baseline required three equal snapshots; exact slots detect displacement
hidden by equal counts. Original pinned API/CLI/full Console immutable PF facts
remained unchanged with honest read-time freshness. No helper restart occurred
between peer, malformed, concurrent, descriptor and idle pressure checks.
Neither absence of a kernel read on denial nor kernel backlog occupancy/peak
resource use was independently instrumented.

All thirteen prior PF checks remained mandatory: missing-helper views, caller and
request refusals, native/public parity, wrong-UID primary/supplementary access,
48 malformed-request denials, aged successful stale selection, sixteen 64-FD
messages with sender-handle preservation/restoration, authorized idle deadline,
outage/stale retention, same-Core recovery, restart expiry and owned shutdown.
Ordinary native route/counter/API/CLI/Console checks, oracle preflight and authority
refusals, checker root refusal and PF controller unprivileged refusal also passed.
Configuration, rules, forwarding flags, enabled services and route topology
remained unchanged, while SSH could change counters. Bootstrap key rejection,
owned process/listener cleanup, VM teardown, base-image and selected-source
integrity passed. Actual executable/oracle/native-tool hashes are retained.

This is finite functional concurrency. Sustained flood, slow-client head-of-line
behavior, RSS/CPU/p95, active-worker interruption, broader installed-service
confinement, arbitrary orphan discovery, forwarding/history-fault requalification,
hardware, native clock changes and real browser/accessibility remain separate.
Core #43, Conformance #17 and full M1 retain their broader open criteria.
Conformance #75 owns this scope; see its
[Test Design](../../testing/M1-pf-concurrent-requests.md).
