# Independent aggregate PF descriptor pressure and idle cleanup

Date: 2026-10-12. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `df89d5db8357ffa786baba77ce97694712d25f08` |

The [sanitized receipt](pf-descriptor-pressure-conformance-2026-10-12.json) binds
actual native execution to 270 frozen source files: Core
134, Console 38 and Conformance 98.
Core/Console merge signatures and the Conformance SSH signature/author DCO were
verified. Current selected blobs matched committed inputs before and after the
run. This evidence follow-up changes documentation only. Fixed native startup paths are normalized to `disposable-startup/` in the public
receipt; executable basenames preserve the build-info identity. Private socket paths,
process identifiers, descriptor rows, credentials and raw inventory/logs are excluded.

All 105 native independent Test/Fuzz seed groups,
19 ordinary read-composition checks and the distinct nine-check aggregate PF
profile passed. Historical seven-check receipts retain their executed scope.
`make check lint test secrets go-check go-race go-fuzz` passed, including 59 Python
tests and seven bounded host fuzz targets. Final fixture-source build/tests/race
passed. Native fuzz executed seed corpora; Core startup suites compiled only.

Core/CLI and the aggregate helper compiled with native CGo, Go 1.27.1 and base cc.
Verified pure-Go Console/checkers/component executables actually ran on OpenBSD
7.9 AMD64 in QEMU 11.1.1 TCG on the ARM64 host, four CPUs and 4096 MiB, with no
host mounts. No installed service or live gateway/NAS/compute system was touched.

The authorized UID/GID 32767 client passed 64 distinct open /dev/null descriptors
in each of sixteen requests: 1,024 passed rights in total. Each reply was a no-fact
invalid-request refusal; sender file handles remained usable. A fixed valid read
succeeded after every round. The same owned helper was independently observed
with real/effective UID/GID 32766 and no direct children before every snapshot.
Native `fstat -n -p` supplied descriptor slots, excluding text/wd/root/tr. The
initial set required three equal snapshots 50 ms apart within two seconds.
After every round, the exact native slot set returned to baseline within two
seconds. Equal counts at different slots cannot qualify restoration. The actual
fixed launcher established RLIMIT_NOFILE 128 before starting the helper.

An authorized client then connected without sending any packet. The actual server
closed the session, or returned the fixed no-fact timeout frame, after at least
two seconds and before the client's five-second deadline. The receipt records
this successful predicate, not an exported timing measurement or which accepted
closure form occurred. A client deadline, early close, error, ancillary data or
facts frame would fail. A subsequent fixed read succeeded; the same helper's
native descriptor set returned to baseline within two seconds. Neither pressure
nor idle required a helper restart. The original pinned API/CLI/full Console PF
facts remained exactly unchanged after both cases.

A fresh independent pfctl/public before/after bracket then selected the latest
successful PF facts for the existing helper outage test; the pressure interval
can span Core's periodic collection. All original missing/denial/native parity,
outage with honest retained stale facts, same-Core helper recovery, restart expiry
and owned shutdown checks remained mandatory and passed. No active pressure or
idle assertion was retried or weakened.

Ordinary native route/counter/public/CLI/Console checks, counter-oracle authority
refusals, ordinary checker root refusal and PF controller unprivileged refusal
passed. Configuration files, PF rules, forwarding flags and enabled services
were unchanged; route topology was unchanged while SSH activity could change
route counters. Bootstrap key rejection, owned process/listener cleanup, VM
teardown, unchanged base image and unchanged selected source inputs all passed.
Actual native fstat/ps hashes, other oracle/tool/executable hashes and exact public
receipts are retained in the sanitized JSON.

Finite functional cleanup only. Sustained flood, worker interruption, RSS/CPU/p95,
full installed-service confinement, arbitrary orphan discovery, history mutation
and forwarding-fault profile requalification, physical hardware, external wire
metering, real browser/accessibility and full M1 acceptance remain open.
Conformance #69 is the bounded scope; Core #43 and Conformance #17 remain open.
[Scoped Test Design](../../testing/M1-pf-descriptor-pressure.md).
