# Authorized rule admission failure evidence

Date: 2026-10-14, America/Denver. Result: scoped native pass.
[Machine receipt](rule-admission-failure-conformance-2026-10-14.json),
[Test Design](../../testing/M1-rule-admission-failures.md),
[Conformance PR #89](https://github.com/gonz0w/arxwall-conformance/pull/89).
Advances Conformance #17 and Core #43; broad criteria and full M1 remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `9cb27d09159c24e9177de93d9acbe9642e3e7b96` | 168 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `91e8d310de2e5fc54c3c8e2a811b3f27114b1fc6` | 137 |

The first signed candidate `677ecf85267168b107a84c6c64f796da94768e0a` failed at
`rules-admission-128-rights-interlock-and-recovery/request-no-fact-eof`, after
reaching the seventh case. Its diagnostic did not distinguish send from read
failure and also reported listener cleanup failure; it is not qualified. Native
components/read/standalone worker and source/configuration/base/VM teardown gates
passed. Review identified the infeasible sender boundary and added an early
native preflight, actual complete 125-right delivery and explicit pressure-only
reset handling. No zero/partial facts, interlock, archival, public consistency or
recovery assertions were waived. The failed attempt remains recorded separately.
The repaired signed candidate passed the complete fresh native profile. All
selected source blobs matched their recorded Git revisions and current bytes. SSH signatures and
DCO are verified; a signed documentation follow-up does not change selected
inputs or upgrade the native candidate. Historical receipts retain their scope.
The isolated OpenBSD 7.9 AMD64 guest used QEMU TCG on ARM64 with four virtual CPUs
and 4096 MiB; this is functional qualification, not hardware performance evidence.
No live lab gateway, NAS, compute service or installed product service was changed.

## Results

All 148 mandatory independent Test/Fuzz
seed groups, 19 ordinary,
29 public rule and
10 standalone worker checks passed.
Host foundation, 70 Python tests, Go/pure-Go,
race, eight bounded fuzz targets and OpenBSD cross-build gates passed. Native
mutation fuzz execution and borrowed Core test assertions are not claimed.

The independent original base-C fixture sent eight fixed requests through the
actual listener: empty EOF, wrong version, duplicate key, trailing byte, 129-byte
request, exact request with one or 125 SCM_RIGHTS descriptors, and exact request
without write-half EOF. Its real/effective/saved UID/GIDs were permanently 65534,
with no supplementary groups, before connection. Kernel root peer verification,
complete actual sends, zero response bytes/control/truncation, explicit no-fact EOF and
restoration of the original three client descriptors passed for every case.
Receive errors were not accepted as EOF; only the delivered-pressure profile
permits an explicitly recorded ECONNRESET. All eight native cases observed EOF;
the alternative reset distinction has portable regression coverage, without
a claimed induced native reset. The stalled case used the shared
six-second monotonic connect/send/read budget and coarse 2.5-second lower bound;
this does not measure the exact product deadline. At 125 delivered rights the entry's hard
NOFILE 128 cannot accommodate its four original handles; fail-closed cleanup is
qualified, not installation of all rights. A native root-only preflight verified
128-right send E2BIG and a complete 125-right send/receive/count/close round trip
with exactly restored descriptors before long builds. The bounded fdpass cluster
and recipient rollback in [OpenBSD kernel source](https://github.com/openbsd/src/blob/master/sys/kern/uipc_usrreq.c)
motivate this distinction; the native preflight establishes the pinned profile. No supplied descriptor granted PF authority.

Each case began with a fresh actual collection and temporally ordered independent
numbered pfctl brackets. The owned healthy listener was drained before the final
cache selection. Native owned-Core identity/stopped state and direct-child
absence corroborated pause/resume. No HTTP request ran while Core was paused.
The new fixed listener was observed idle with its descriptor table and empty safe
journal, original socket permissions/authority and absent reserved worker ID.

Each faulty request caused owned listener exit 70/reap, observed absence of the
fixed entry/worker in independent native process-name inventory and absence of
reserved real/effective worker IDs. The original safe journal inode retained `!`,
with unchanged socket identity. After Core resume, ready OS and honest
stale/native-error retained exact rows, scope, scanned/count and fact times.
Selected API, actual CLI, full/fragment Console and every limit-one page agreed
for both the previous and failed selections, with honest read-time freshness.
The private transport has no typed failure envelope; no public timeout/malformed
code is invented from empty EOF.

Restart refused even after owned socket removal. Explicit disposable root
reconciliation required resolved owned actors and corroborated idle Core pause,
exclusive journal lock, safe root-only single-link regular inode and exact `!`.
It renamed that original inode intact into its fixed admission-fault archive,
then exclusively created a distinct empty journal. No failed inode was truncated.
Original entry and actual worker hashes remained unchanged across all eight cases
and at matrix completion, before the existing intentional failing-entry gate.
The pressure case recorded `eof` as its
actual no-fact closure. All eight actual mode/send byte/right/closure rows are in
the machine receipt. The same Core and credentials recovered through a new explicitly started owned
listener, fresh independent PF brackets and all public consumers/pages. Failed
selected generations and all eight archived inode/bytes remained immutable.
The driver independently required all eight archive hashes after all public gates.

Root and native rights-roundtrip preflights plus six authority/argument refusals passed before product builds.
The static fixture source/image and native header fingerprints were verified.
All previous 192 wrong-peer denials/cohorts, five public worker failures, ten
standalone worker checks, five worker archives, original worker restoration,
failed-dispatch marker, Core expiry and owned shutdown passed. Counter-oracle
refusals, bootstrap rejection, complete source closure, unchanged native
PF/configuration/routes/services snapshots, VM teardown and immutable base image
passed. Sanitized image/tool/source hashes and ordered outcomes are in the
machine receipt; private keys, inventories, PIDs/inodes and diagnostics stay local.

## Limits

This finite serial matrix extends the reviewed listener fail-stop boundary.
It adds no product mutation, dependency, public selector, service installation,
automatic recovery or reset command. Authorized bad callers can deliberately stop
the conservative listener; this qualification does not remove that availability
tradeoff. Process absence is a bounded observation, not continuous/exhaustive
containment or independently traced pre-PF syscall absence. Continuously active
collection, all ancillary forms, mixed fairness/floods, active normal worker/PF
ioctl interruption, fault forwarding, sustained CPU/RSS/p95 or hardware budgets,
functional health, browser/accessibility/install and full M1 remain separate.
The older Core component fixture ignores WriteMsgUnix errors for its 128-right
case, so that historical component alone cannot establish actual 128-right
delivery. This independent candidate requires actual sends and the separately
qualified kernel boundary; correction of that older component fixture remains
tracked under Core #43. Historical claims are not upgraded here.
Aggregate PF pressure/meter and service-failure profiles were not rerun; their
historical receipts retain their named candidates and scope.
