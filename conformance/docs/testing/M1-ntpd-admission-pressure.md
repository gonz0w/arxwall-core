# Independent ntpd caller admission and finite read pressure

Date: 2026-10-15. Implementation candidate under existing Conformance #17 and
Core #43, following merged Conformance PR #96. One grouped deliverable; no child
issue per vector. Reviewed Core ADR 0024, service checks v1 and ntpd Test Design
NTP-03/04/08/09/10/12 subsets apply, alongside M1 PRIV-01, LIMIT-01, CONTRACT-01,
FAIL-01, NOCHANGE-01 and BUILD-01. Broad criteria remain open.

Extend `make native-ntpd-consumers` with five mandatory groups while retaining
all nine actual native reader/API/CLI/Console lifecycle groups and every startup,
component, provenance, preservation and teardown gate. The new exact receipt
kind distinguishes this wider profile from the historical nine-group receipt.
Historical evidence retains its executed candidate and original scope.

## Owned requester and direct admission matrix

A first-party base-C fixture compiles inside the same owned isolated OpenBSD
7.9 AMD64 VM with base cc, no Core headers or packages and no new product
runtime dependency. It accepts only fixed caller-profile and malformed-operation
enums, never a target/path/PID/shell. Its sole endpoint is the existing protected
reader socket. Before connect it checks all six actual UID/GID values and exact
supplementary groups. Socket metadata/device/inode and bind-time root peer pair
must match; this does not claim the answering reader remains root.

Root-only native socketpair preflight requires complete one- and 125-right
send/receive/close round trips and actual 128-right E2BIG refusal. The fixture
clears its own root supplementary groups and limits its own descriptors to 256
for the calibration. These sends do not claim
that a pledged production receiver can accept rights. Six unknown/extra/authority
entry cases must fail without stdout, before endpoint access.

Direct admission runs **before Core starts**, isolating no-fact closures from a
concurrent successful native collection. Four profiles each make six serial
requests: root 0/0, wrong UID 65533 through primary group 65534, wrong UID 65533
through supplementary group 65534 with primary 65533, and allowed UID 65534 with
wrong primary 65533 plus supplementary 65534. Clients send a complete valid eight-byte request and half-close. If the reader
already closed during send/half-close, require explicit EPIPE/ECONNRESET/ENOTCONN,
zero or eight sent bytes and completed zero-fact closure inside 500 ms, below
the 750 ms framing deadline. A connect-only timeout cannot qualify credential
refusal. Successful full requests must still return zero facts; an accepted
native or busy reply fails this wrong-caller check.

Nine authorized cases follow: empty, version, operation, reserved byte,
truncated, extra, duplicate, complete request without EOF and four-byte slow
partial without EOF. Every case requires actual bytes sent as applicable,
zero returned bytes and bounded closure, with no guessed success. EOF and reset
are separately reported; a timeout or send failure cannot become refusal.
The single 2.5-second monotonic requester bound includes connect/send/closure.
The reader's existing 750 ms accepted-client bound is unchanged; the outer bound
also accommodates process/transport scheduling and is not a precise timing or
flood/fairness benchmark.

After each profile/case, independently require sole owned helper PID, all six
IDs 32764, zero groups, exact stdio/unix pledge, active locked unveil, no direct
children, same protected endpoint and exact original descriptor-slot properties
0–4. Private fstat rows/identities stay private. This observes a closed stable
boundary; it does not prove its unveil rule contents or exhaustive containment.

One- and 125-right authorized requests separately require **successful sendmsg
of all eight request bytes with the actual declared rights count** before their
zero-fact closure qualifies. The receiver may fail-stop under kernel descriptor
policy or stay alive with the unchanged exact profile/descriptors. Record the
actual disposition. Never claim a right reached/was accepted by the pledged
receiver, or that its MSG_CTRUNC branch executed, solely from sender success.
A surviving reader is explicitly ended through its owned handle. For both cases,
reap, require zero helper census, retain the same dead endpoint, refuse implicit
restart, reconcile its exact device/inode/ownership/mode/link and explicitly
restart the unchanged fixed production image. No automatic product recovery.

## Running Core and mixed management cohort

After the original real-daemon parity and 64 pinned reads, prepare 32 controller
goroutines before one release barrier: eight wrong-peer fixture launches, sixteen
authenticated pinned service-check GETs and eight single-attempt refresh POSTs.
The fixture processes launch after release; this is finite prepared work, not
proof of simultaneous socket/handler residency or fairness. All work completes
and joins within a three-second request bound, including owned requester cleanup.

Every pinned envelope passes the independent known-schema oracle and retains
exact selected result/scope/count/attempt/fact intervals. Scheduled/coalesced 202
and exact refresh_throttled 429/Retry-After 2 are the only accepted refresh
outcomes. Counts sum to eight with both accepted and throttled responses present;
all eight native peers must return actual identity-checked no-fact closure.
Portable negative controls use a server-side 32-arrival barrier, changed facts,
wrong refresh responses, failed peers and cancellation to ensure no participant
escapes joining or false evidence qualifies.

After the cohort drains, a fixed 3.5-second token-refill interval precedes a new
readiness collection, not a retry of a cohort request or injected fault.
Subsequent controller refresh scheduling reuses the existing six-second public
throttle pace: at most three POSTs, only typed one/two-second refresh_throttled
delays, with every transport/other refusal/malformed response/exhausted attempt
failing. No cohort request or native helper operation is replayed. Require
fresh corroborated predicate/API/CLI/full/fragment parity and restored helper
profile/descriptors before proceeding to every original timeout/kill/interlock/
explicit same-Core recovery/empty-cache/expiry/cleanup group. Product collection,
rate/deadline/refresh policy and public contract stay unchanged. The owned
controller's total bound is seven minutes; the host composition call is bounded
to 450 seconds. These fixture orchestration bounds do not relax product budgets.

All selected C/Go/Python sources, fixture/product/native images, toolchain/release
pins and exact candidates must match the frozen receipts. The chronological
preparation capture/frozen image map repair from PR #96 remains enforced before
and after the measured window. Native source inputs, config/PF/forwarding state,
route topology, passive process names and ntpd config/drift, bootstrap refusal,
owned process/credential/listener/endpoint/VM cleanup and immutable base integrity
remain mandatory. Publish only fixed case names, counts and dispositions after
successful teardown; retain every unqualified attempt separately.

## Remaining acceptance

No native request-count oracle or invalid-request token-consumption proof is
added. The real daemon is observed as already configured; no synchronized state
is manufactured. Rights refusal does not prove rights receive/truncation. No
continuous census, exhaustive daemon/confinement/credential-matching endpoint
replacement, sustained CPU/RSS/p95/connect flood, physical hardware, combined
PF/rule/service pressure, forwarding under this cohort, installed identities/
services/reboot or browser/accessibility/full M1 qualification follows. Shared
development identities do not qualify packaged account separation. Existing
Conformance #17/Core #43 and dependent benchmark #18 stay open. No daemon control,
clock/peer change, public network probe or live lab change is introduced.

## Superseded bring-up candidate

The initial signed candidate was interrupted during native CGo preparation after
its C compilation/descriptor preflight, before admission/consumer execution.
Source review found connect-only wrong-peer closures could be explained by a
framing timeout. The strengthened requester sends a complete valid request or
corroborates an explicit early transport close inside 500 ms; host negative
controls reject unsent/partial/time-out-only peer evidence. The run stays
unqualified, its private log/cancellation metadata is retained, and owned VM
cleanup plus immutable base verification precede the complete fresh run. This
changes a test oracle, not product caller policy or any product deadline.

## Executed scoped evidence

The [native receipt](../research/M1/ntpd-admission-conformance-2026-10-15.md)
records all fourteen groups and 174 component groups at the signed strengthened
candidate. One sent right produced fail-stop; 125 produced live refusal. Both
required exact endpoint reconciliation. The mixed cohort recorded one scheduled,
five coalesced and two throttled refreshes. The superseded connect-only candidate
was canceled during native build and remains unqualified. These finite results
retain every remaining acceptance gap above.
