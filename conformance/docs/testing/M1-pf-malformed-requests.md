# M1 independent malformed aggregate PF requests

Status: implementation candidate; native qualification is recorded separately.
Scope: Conformance #73, bounded child of Core #43, related Conformance #17.
Requirements: M1-003/005/007/009; PRIV-01, PARSE-01, LIMIT-01, CONTRACT-01,
NOCHANGE-01, BUILD-01 in the Core M1 packet and PF helper Test Design.

Only the owned disposable OpenBSD 7.9 AMD64 guest is exercised. Product helper
policy, socket configuration and dependencies remain unchanged. Public management
facts are checked independently; Conformance imports no Core package.

The controller launches fixed clients with real/effective UID/GID 32767 and an
exact empty supplementary group set. All identities are checked before dial.
Twelve fixed nonempty single-record vectors are sent, four rounds each:

| Vector | Invalid request |
|---|---|
| Unknown field | Valid request plus a native path field |
| Duplicate | Repeated version key |
| Operation | Injection-like `pfctl -d` operation |
| Trailing | Valid request followed by a second object |
| Oversized | 1,024 bytes, beyond the fixed request cap |
| Version | Unsupported integer version 2 |
| Version type | String version instead of integer |
| Operation type | Null operation instead of string |
| UTF-8 | Invalid byte inside the operation string |
| Truncated | Incomplete object |
| Empty object | Missing both required fields |
| Array | Request object inside a top-level array |

Every request write must complete exactly, without ancillary data. The only
accepted reply is the canonical version-one `invalid-request` response with no
extra/duplicate fields or facts. Server EOF must follow before the total two-second
connect/write/read/closure deadline. Client deadline/error, trailing response
record, ancillary, truncation or unknown flags fail. The shared EOF guard permits
only OpenBSD-preserved close-on-exec/nonblocking input flags, with no end-of-record
flag. No active denial assertion is retried. Fixed stage diagnostics remain bounded
and never expose native paths, packets or raw errors.

After each of 48 denials the same helper must accept an authorized fixed PF read
and restore its exact native fstat descriptor-slot baseline within two seconds.
Native ps verifies its real/effective UID/GID 32766 and absence of direct children
before every descriptor snapshot. The baseline requires three equal snapshots.
Original pinned API/CLI/full Console PF facts must remain unchanged after all
vectors; all existing wrong-peer, descriptor/idle, outage/recovery/expiry and owned
cleanup checks still pass. These observations qualify no-fact refusal and recovery;
they do not instrument or independently prove absence of a kernel PF read.

The new malformed-request check is
`pf-helper-malformed-request-denial-closure-and-restoration`. Qualification requires
thirteen ordered PF checks and the distinct kind
`independent-pf-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
The second new check, `pf-successful-selection-ages-stale-with-immutable-facts`,
requires the original successful selection to age past 31 seconds while keeping
its successful latest status and all attempt/fact/count fields unchanged. API/CLI
and full Console must report honest stale freshness. State is a read-time
projection under the [management v1 contract](https://github.com/gonz0w/arxwall-core/blob/11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242/docs/contracts/management-v1.md); the candidate profile is ready through thirty seconds and stale after
that (or on clock rollback). False ready/stale projections and substituted immutable
fields fail. No newer generation is substituted. The bounded poll is at most forty
seconds and must preserve selection availability.

Historical seven/nine/eleven/twelve-check receipts retain their original scope; relabelled
partial lists cannot qualify. Exact keys/types/unique fields, empty diagnostics
and native unprivileged controller refusal remain mandatory.

Regression tests reject substituted IDs/groups, unknown request modes, facts,
wrong statuses, duplicate/trailing replies and invalid time bounds. An actual
owned native seqpacket substitute verifies the write, canonical reply/EOF and
rejection of fact-bearing, wrong-status, duplicate and extra-record responses.
It tests the oracle, not helper policy. Existing EOF regression and bounded PF
fuzz target also cover the shared denial guard.

Run `make check lint test secrets go-check go-race go-fuzz`, freeze clean signed
source closures in all three repositories, then `make native-read`. All native
components, nineteen ordinary checks, thirteen PF checks, authority refusals,
preservation, bootstrap rejection, owned cleanup, VM teardown, unchanged base and
unchanged source gates must pass. Core/CLI/helper compile natively with CGo;
pure-Go Console/checkers/component suites actually execute on the native kernel.
Core startup suites are compiled only; native fuzz executes seed corpora.

Finite functional denial/cleanup only. Sustained flood/resource budgets, worker
interruption, installed-service confinement, forwarding/history requalification,
hardware, real-browser/accessibility and full M1 acceptance remain open. No live
gateway/NAS/compute, installed service, runtime dependency or product write is used.
