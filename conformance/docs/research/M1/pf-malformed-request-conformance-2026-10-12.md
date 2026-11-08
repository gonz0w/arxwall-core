# Independent malformed aggregate PF request qualification

Date: 2026-10-12. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `696a010cf0aa289ec98231b3bb2ad57f6f1aa759` |

The [sanitized receipt](pf-malformed-request-conformance-2026-10-12.json) binds
actual native execution to 279 frozen source files: Core
134, Console 38 and Conformance 107.
Core/Console merge signatures and Conformance SSH signature/author DCO were
verified. Current selected blobs matched committed source before and after the
run. The evidence follow-up changes documentation only. Native startup paths
are normalized and build-info filenames retain only their basenames. No credentials,
private paths, process identifiers, raw descriptor rows or inventories are published.

All 116 native independent Test/Fuzz seed groups,
19 ordinary checks and thirteen aggregate PF checks passed. Host foundation,
Go build/test/race and seven bounded fuzz targets passed (59 Python tests),
alongside final denial-seed fuzz and native test cross-compilation. Native fuzz
executed seed corpora; Core startup suites compiled only. Historical receipts
retain their original candidates and scope; an eleven/twelve-check list relabelled with
the new kind cannot qualify.

Actual Core/CLI/helper compilation used CGo on OpenBSD 7.9 AMD64 with Go 1.27.1
and base cc. Verified pure-Go Console/checker/component executables actually ran
on that native kernel. QEMU TCG on the ARM64 host used four CPUs and 4096 MiB,
without host mounts. Product helper policy, socket modes/configuration and runtime
dependencies were unchanged. Only the test-owned disposable guest was exercised;
no live gateway/NAS/compute or installed service was touched.

The fixed clients checked actual real/effective UID/GID 32767 and an empty
supplementary group set before each connection. Twelve malformed vectors ran
four times each: unknown field, duplicate key, injection-like operation, trailing
object, 1,024-byte packet, unsupported version, string version, null operation,
invalid UTF-8, truncated object, empty object and top-level array. Each of 48
complete nonempty seqpacket writes had no ancillary data and received exactly the
canonical version-one no-fact invalid-request response followed by actual server
EOF before the total two-second connect/write/read/closure deadline. No denial
assertion was retried. The receipt records the passed fixed budgets, without
exporting precise per-request timings.

Client deadline/error, facts/extra/duplicate fields, non-JSON whitespace, ancillary,
truncation, unknown flags or another response record would fail. EOF requires
zero data/control and no end-of-record flag; only OpenBSD's preserved close-on-exec
and nonblocking receive input flags are allowed. The native transport oracle
regression passed canonical denial/closure and rejected fact-bearing, wrong-status,
duplicate and extra-record substitutes. This tests the independent oracle;
the actual product helper denials are separate mandatory composition checks.
The earlier exact native EOF flag-pair regression also passed. The original
successful selection was observed older than 31 seconds with latest status ready
and honest stale state across API/CLI/full Console. All immutable attempt/count/
fact fields remained exact; current profile freshness is ready through thirty
seconds and stale thereafter. Clock rollback semantics have component coverage
only; no native wall-clock change was induced.

Every denial was followed by a healthy authorized fixed native PF read and exact
native fstat descriptor-slot restoration within two seconds. Native ps observed
the same owned real/effective UID/GID 32766 helper with no direct children before
every snapshot. The initial baseline required three equal snapshots; exact slots
rather than counts detect displaced descriptors. The original pinned API/CLI/full
Console PF facts remained unchanged after all malformed vectors. The helper was
not restarted between peer denials, malformed vectors, descriptor pressure and
idle-session checks. No-fact refusal and recovery are observed independently;
absence of a kernel PF read is not independently instrumented by this fixture.

All existing 32 wrong-UID group-access denials, sixteen 64-descriptor denials,
sender-handle preservation, per-round native restoration, authorized idle server
deadline, fresh native/public bracket, outage/stale retention, same-Core helper
recovery, Core restart expiry and owned process/listener cleanup passed.
Ordinary native route/counter/API/CLI/Console checks, counter-oracle preflight and
authority refusals, checker root refusal and PF controller unprivileged refusal
also passed. Config files, rules, forwarding flags and enabled services remained
unchanged. Route topology remained unchanged while SSH could alter counters.
Bootstrap key rejection, VM teardown, base-image integrity and selected source
integrity passed. Native tool/oracle/executable hashes and exact public receipts
are retained without private rows.

This is finite functional denial/cleanup. Sustained stress, RSS/CPU/p95, worker
interruption, broader installed-service confinement, arbitrary orphan discovery,
forwarding/history profile requalification, hardware, browser/accessibility and
full M1 remain open. Core #43 and Conformance #17 retain their broader unchecked
criteria. Conformance #73 owns this bounded scope; see its
[Test Design](../../testing/M1-pf-malformed-requests.md).

Retained failed attempts do not qualify:

- Attempt 1 at `91fe6ee86a174d9df1f05f675a85c5facc66d2ff` failed at `pf-helper-repeated-descriptors-cleanup-and-pinned-facts`. Preservation/cleanup results remain in the sanitized receipt.

The first candidate failed the later pinned descriptor-pressure comparison; native
components/ordinary checks and preservation/teardown/base/source gates passed,
but the PF profile did not qualify. Public management v1 permits read-time
freshness projection. The signed oracle repair separates immutable facts/attempts
from correctly aged stale state and adds a mandatory native age-transition check.
No product policy or freshness window changed. Only the final complete pass
qualifies.
