# Public fixed-worker failure and recovery matrix

One consolidated deliverable under [Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17)
and [Core #43](https://github.com/gonz0w/arxwall-core/issues/43), applying M1
FAIL-01, CONTRACT-01, LIMIT-01, PRIV-01, RESTART-01 and BUILD-01. Use the reviewed
Core fixed supervision/listener/public-rule designs and the
[owned fixture reconciliation decision](../decisions/0005-owned-rule-fixture-reconciliation.md).
Requirements below are not passing native evidence.

`make native-rules` must preserve the complete standalone ten-check worker matrix
and all existing ordinary/rule composition gates. Its public rule controller adds
five fixed build-time failure images in one ordered matrix:

| Image | Public and lifecycle result |
|---|---|
| Closed-output stall | Failed read retains native facts; real listener stops and interlock persists |
| Output-holding descendant | Same public failure with independently resolved reserved identities |
| Oversized output | No partial/oversized counter facts enter public pages |
| Complete frame with failed exit | No synthetic zero or replacement facts enter the cache |
| Successful malformed frame | No malformed or partial frame becomes facts |

For every case require a new same-context selected generation with stale state
and the actual public transport's `native-error`. The listener does not transmit
the supervisor's typed failure codes; do not relabel a closed transport as a
public timeout/limit/malformed result. Preserve the exact predecessor's scope,
scanned count, rows, count and successful fact times. Its new failure attempt must
follow that predecessor's completed attempt. OS facts remain usable/ready.

API, CLI, full and qualified fragment Console, every limit-one page and the older
selected snapshot must agree. Selected read-time age may change state to stale;
immutable fact/attempt metadata may not change. No fabricated zero, replaced row,
retimed fact, identity switch or current-generation fallback is accepted.

Require exact owned listener exit 70 within a bounded wait, worker UID/GID absence,
retained marker, owned socket removal and refused restart before reconciliation.
Only the owned idle Core is SIGSTOP/SIGCONT-controlled during image/state changes;
independent native state/identity/child checks must corroborate both transitions.
No discovered PID grants signalling authority. Fixed original/failure images and
root state directories are checked before use; their complete hashes are frozen.
The explicit controller archives every original `!` inode without truncating it,
exclusively creates a distinct empty marker, restores the actual normal worker
and requires independently bracketed recovery through the same Core/credentials.
Verify all five archives and the original worker hash again after the matrix.

The strict wider receipt requires five ordered public case gates and one final
archive/recovery gate, followed by the original failed-dispatch/expiry/shutdown
gates. Missing/reordered/retagged old receipts, authority refusals or archive/image
restoration fail qualification. Preserve all source closure, native tool/header/
binary hashes, ordinary counter oracle, config/PF/route/service snapshots,
bootstrap rejection, owned cleanup, VM teardown and base image comparisons.

Run required host/race/eight bounded fuzz targets and meaningful independent
oracle/marker/state regressions. Qualify a clean signed three-repository candidate
on owned disposable OpenBSD 7.9 AMD64; publish a sanitized exact receipt separately.
Do not borrow Core tests or import product decoders. No live lab system is used.

This covers five finite denied-worker cases, explicit fixture reconciliation and
public stale preservation. It does not interrupt an active PF ioctl/Go collector,
prove arbitrary orphan discovery/full confinement, measure sustained resources,
qualify dual-stack forwarding under these faults or complete M1 acceptance.

The [2026-10-13 native evidence](../research/M1/public-worker-failure-conformance-2026-10-13.md)
records the complete passing matrix at its executed candidates.
