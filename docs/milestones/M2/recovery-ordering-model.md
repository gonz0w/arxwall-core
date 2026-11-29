# Recovery ordering specification experiment

Status: **Executable synthetic research; no guardian or native qualification.**

Historical scope: the retained executable describes the pre-2026-10-22 hard
durable-commit deadline and assumed atomic arbiter. The maintainer's
[watchdog/admission amendment](../../adr/0029-guardian-watchdog-boot.md) permits
timely admitted settlement after the deadline. This model is not a check of that
current production direction. Its sources/results and unsafe late-publication
counterexamples are preserved unchanged; no new model campaign is claimed.
Tracks [Core #45](https://github.com/gonz0w/arxwall-core/issues/45), CHANGE-02/04/05
and C-JOURNAL/FAULT/CONFIRM/STORAGE/BOOT/STATUS in the [M2 Test Design](TDD.md).
The [packet](README.md) and [EDD](EDD.md#durable-state-machine) retain their
blocking native decisions. Maintainer merge of [Core PR #85](https://github.com/gonz0w/arxwall-core/pull/85)
on 2026-10-16 establishes the proposal baseline, not a native acceptance result.

## Question and bounded outcome

Can a candidate confirmation, independent expiry, delayed storage publication
and guardian restart disagree about the policy that recovery or boot must use?
The [executable model](../../../tools/recovery-model.py) enumerates a finite graph
and records shortest counterexample traces. It deliberately includes unsafe
designs as negative controls; a successful run must reject each of them.

Run `make recovery-model` for a JSON report. `make test` includes the behavioral
and full-graph checks. Only the Python standard library is used. The tool reads
no configuration, starts no process or listener, uses no real clock, writes no
journal and has no PF, credential, native helper or runtime API integration.

The graph starts with an already confirmed old baseline and considers one job,
one candidate and at most one guardian restart. It separates preparation, durable
arming, reload, state clearing, fresh proof, explicit confirm, durable publication,
acknowledgement, expiry, recovery and startup record selection. A restart may
occur at every stage, including after durable commit with a lost acknowledgement.
The model retains proof history for invariant checking; it is not a reusable
receipt. Startup cannot return to awaiting confirmation in the required model.

## Assumptions and checks

The `atomic-specification` profile **assumes** an indivisible, authoritative
durable-publication/expiry decision. It describes required results; it supplies
no syscall, disk layout, fence, cancellation mechanism or protocol that can
achieve this. Preparation and arming durability are also abstract events, not
tested file operations. The fresh-path event assumes trusted verification and
is not proof that a verifier exists. Boot loads and state clearing are abstract
successful events, not native failure coverage. Unknown storage ordering enters
a blocked outcome with no modeled operator reconciliation or further apply.

| Check / negative control | Required model result |
|---|---|
| Complete required graph | No invariant violations; normal confirmation, old-policy recovery, restart recovery and blocked uncertainty are reachable |
| Activation before durable arming | Counterexample: native mutation lacks prepared, armed recovery intent |
| Awaiting without state clearing | Counterexample: policy is offered for confirmation before the declared native stages finish |
| Acknowledgement before durable commit | Counterexample: client success can disagree with the boot record |
| Independent timer plus asynchronous storage publication | Counterexample: old policy is restored and reported recovered, then a previously submitted write publishes candidate boot intent |
| Restart with a fresh confirmation window | Counterexample: an unconfirmed job resumes instead of resolving confirmed intent |
| Confirmation without fresh path proof | Counterexample: explicit action alone cannot establish the required path |

Both orderings at the commit/expiry boundary are enumerated. In the required
profile, commit first selects candidate intent even if acknowledgement is lost;
expiry first selects old intent and cannot later publish the candidate. Exact
deadline rejection belongs to that assumed serialization; no modeled timestamp
or scheduled event establishes a physical timing guarantee.

The explorer uses breadth-first state deduplication, with no depth cutoff or
pruning after an invariant failure. Equivalent histories merge; shortest traces
are witnesses, not a listing of every history. Exhausting the hard state cap is
an error, never partial success. Every negative-control trace is replayed by the
tests. Positive confirmation/expiry/restart/lost-ack/unknown outcome witnesses are
also required, so deleting a transition cannot earn a vacuous invariant pass.
Reports always identify synthetic scope and native qualification as false.

## Remaining design gate

An independent timer alone does not satisfy the modeled requirements when a
storage publication can outlive expiry. Moving storage to a worker, checking the
clock before submitting a write or reporting recovered before fencing outstanding
writes does not resolve the demonstrated ordering. This is a counterexample to
the modeled designs, not a theorem about every possible native implementation.

Core #45 still needs a concrete restricted guardian/private protocol, trusted
management verifier, commit/expiry arbiter and qualified storage/boot behavior.
Any native proposal must explain how it refines the abstract durable decision
without assuming away stalled or late writes, and provide independent failure
evidence. This experiment does not implement journal persistence, mutexes, caller
admission, idempotency retention, multi-job/epoch replay, PF/state operations,
power-loss recovery, network safety, performance or liveness. Repeated crashes,
corrupt/partial storage, out-of-band writers and native operation failures remain
outside this bounded graph. M1/M2 acceptance and both Core #45 criteria stay open.
