# M2 engineering design

Status: **Proposal baseline; watchdog/admission amendment adopted for source
implementation on 2026-10-22. No native implementation or successful recovery claim.**
Date: 2026-10-16. Related: [PRD](PRD.md), [Test Design](TDD.md),
[policy contract](../../contracts/policy-v1.md), [plan contract](../../contracts/change-plans-v1.md).

## Roles and trust

For CHANGE-01, the [confirmed policy read](../../contracts/planning-authority-v1.md)
requires a dedicated backend credential and guardian operation 3.
`ListenPlanning` finishes profile admission and checks credential separation
before binding one loopback socket for both backend credential classes.
In the commissioned package, `serve-planning` additionally requires a
live guardian read before bind. The operator provisions the two distinct
verifiers locally. Client bearers stay in a separate root-only directory.
The foreground server runs as `_arxcore` and owns neither installation nor
credential creation. It does not participate in boot or watchdog decisions.

An explicitly enabled [planning service](../../../packaging/openbsd/README.md#supervise-the-planning-reader)
may start after guardian recovery. It owns one unprivileged worker and a
bounded restart budget. The worker must repeat admission on restart.
The local operator rotates both credentials with the reader stopped.
The principal remains stable. Existing readers block rotation, and an
incomplete publication blocks new readers. Neither operation may affect
the selected policy or the watchdog.

The opt-in [change service](../../engineering/firewall-changes.md#supervise-the-change-relay)
uses the same lease and worker lifecycle. Its dedicated command selects
a separate credential and never grants apply or confirmation. On the
isolated upgrade path the target stages a fresh verifier key locally and
passes only public digests to the offline builder. The signed per-install
package still binds the verifier pair. Renewal preserves the enrollment,
boot selector, recovery script and durable history. The LAN client verifies
the intended address, current validity and dedicated issuer independently.

A review must retain the exact epoch, decimal sequence and confirmed
revision. On drift the caller must obtain a new review before submitting
the proposed change. The [change relay](../../contracts/firewall-console-v1.md#withdraw-before-handoff)
allows either withdrawal or LAN handoff of a ready plan. The operator
cannot recall a grant or interrupt recovery. Closing a review consumes
the plan key, releases its resources and preserves the confirmed policy.
A status request for a decision binds the original context and plan ID.

[Offline rule drafts](../../engineering/firewall-drafts.md) use bounded
standard input before any service or credential lookup. Each edit selects
a stable ID, preserves unrelated objects and revalidates the whole policy
before emitting canonical JSON. Review compares two supplied policies and
grants no authority to plan, apply or confirm a change.

The offline exposure command displays the [F-P01/1](publication-preview.md)
review of one policy and its declared network facts. It uses the compiler's
normalized surviving sources, both tuples, linked rule, revisions and coverage
gaps. Only publication entries count as forwards. Missing facts or a refused
compilation leave the report unavailable, with no count or partial rows.

[Effective access for a fresh flow](../../engineering/firewall-drafts.md#which-rule-wins)
uses the same complete F-P01/1 review. Supply two distinct zone IDs and
one numeric same-family source and destination after destination translation.
TCP and UDP specify the destination port. Echo means a code-zero request
of type 8 or 128. The strict query is bounded to 1 KiB.

Check each host route, address family and zone, including gateway, local
and transit exclusions, even with no rules. Rebind the declared facts with
the existing parser and a separate bounded prefix work budget. Verify both
revisions before reading the compiler's surviving prefixes and services.
Skip disabled and empty entries. The first matching rule decides. Other
matches explain ordering only for that tuple. Source NAT comes exclusively
from the winning allow's matching fragment. Only complete analysis with
no matches returns default deny. Preserve compiler warnings and withhold
any verdict on refusal. This supplies no live status, authority, state
prediction, reverse permission or proof that a public mapping is reachable.

For gateway operations, Console/CLI use the authenticated management API. Core validates bounded typed
input, prepares reviewable plans and reports jobs. The compiler consumes the
validated model and fixed profile, without network/DNS lookups. The guardian
independently validates authorization/context, regenerates/verifies the approved
candidate through a fixed trusted compiler boundary, owns its private artifacts,
arms recovery and executes only reviewed native operations.

Core cannot upload a PF file, choose a helper, pass an executable/FD or alter a
deadline. A plan ID/hash is not authority. The guardian verifies actual local peer
credentials and its own current authority state; it does not trust a Core boolean
claim that drift, persistence or recovery is safe. The exact identities, private
wire format, native operations and achievable sandbox remain Core #45 gates.
The [source-adopted watchdog/boot direction](../../adr/0029-guardian-watchdog-boot.md)
uses one minimal root C guardian with no independent feeder. Do not reuse M1
socket/group authority. Installed guardian and boot entries remain refusal-only.

## Planning, ownership and drift

Resolve static interface bindings against an independently observed boot context,
name/index, routing domain, addresses and numeric routes. Refuse ambiguity,
unsupported profiles or unmanaged policy. Canonicalize policy, render deterministically,
cap expansion, run a bounded native parse-only check and produce semantic,
exposure and rendered diffs. Syntax success is not reachability or safety proof.

A plan binds candidate revision/artifact hash/compiler profile, authority epoch/
sequence/confirmed revision, native PF generation and configuration fingerprint,
topology fingerprint and selected management path. Plans are immutable, private,
expire after five minutes, and never silently rebase. Native PF generation alone
cannot represent mutable tables/options or topology. The first profile rejects
foreign/mutable inputs rather than claiming a complete generic drift detector.

Immediately before activation, hold the guardian's exclusive mutation lock and
recheck all bindings plus stored artifacts' ownership, type, link count and exact
bytes. Reject drift/staleness before mutation; repeat observations after each
native stage. This lock serializes Arxwall operations, not a competing root tool.
Exclusive host ownership is required; observed external writes during an armed
change invalidate confirmation and invoke recovery to owned confirmed intent.

## Durable state machine

Authoritative records are versioned and bounded, with job ID, authority epoch/
sequence, previous/candidate revisions and immutable bundle hashes, stage,
idempotency binding and confirmed commit identity. Paths come from fixed private
storage and validated IDs; never from clients. Reject symlinks, unsafe ancestors,
wrong owners/modes, extra links, unexpected files and mismatched digests.

Stage immutable bundles in the same qualified filesystem. Check every write,
file synchronization, namespace publication and parent-directory durability
operation. Keep the old confirmed bundle until the new authoritative confirmed
record is durably published. Retention is bounded, but never discard a bundle
referenced by an armed or ambiguous journal. Disk full, unsupported sync or
unknown journal schema is an error, never a reason to proceed unarmed.

| Stage | Required transition / crash disposition |
|---|---|
| planned | No native change; revalidate context and exact candidate before apply |
| prepared | Previous/candidate bundles and recovery intent durable; no mutation yet; discard on refusal, keep evidence of uncertainty |
| armed | Independent guardian owns fixed monotonic admission deadline and qualified hardware watchdog; durable armed receipt precedes first native write |
| activating | Apply candidate PF; clear all states; verify declared stages. Any error/unknown exit/cancellation after arming enters recovery |
| awaiting-confirmation | Candidate active, previous policy still confirmed/persistent; original deadline continues |
| committing | Fresh proof and explicit confirmation admitted before the deadline; settle one durable confirmed commit without competing rollback, then acknowledge success |
| confirmed | Candidate is confirmed and boot-persistent; increment authority sequence, consume proof and release apply lock |
| recovering | Restore exact previous confirmed policy and clear all states; do not cancel recovery on Core/Console loss |
| recovered | Restored policy corroborated; increment authority sequence, retain failure history and release lock |
| recovery-failed | Keep last observed enforcement; block further applies/confirmation; preserve journal and report local-console intervention |

“Committing” is not itself a durable success. A crash before the authoritative
confirmed commit recovers the old policy; after it, boot recovery loads the new
confirmed bundle. Acknowledgement loss is resolved by reading job/commit identity.
An unreadable/ambiguous commit must never be guessed from the active ruleset.
The 2026-10-22 amendment changes expiry to confirmation admission. The one guardian
decides admission before the original deadline; once admitted, that execution
cannot race rollback against publication. Known completed synchronous commit
stages may feed the watchdog after the deadline; blocked/unknown work has no
independent feeder. This introduces no new overall durable-settlement deadline.
Guardian death/stall relies on a qualified appliance hardware watchdog and
recovery-first boot, not process-kill or pathname cancellation. Hardware presence,
actual period/sole feeding, reset/controller fencing, storage durability and boot
authority remain mandatory unproved gates. The state table does not make file
operations atomic. Ambiguous outcome is unknown/recovery-required; block further
mutation and never infer a winner from a response, checksum or timestamp.

Durable arming advances the authority sequence once and invalidates older plans.
The job exposes that new tuple for confirmation. Transient activation stages do
not advance it; the confirmed commit or completed recovery advances it once more.
Sequence overflow blocks mutation. Epoch changes on boot/authority reconstruction
prevent replay across contexts, even if identical policy bytes are restored.

A guardian restart or reboot with any unconfirmed/uncertain armed journal recovers
confirmed intent before admitting another apply. Never reset the timer to grant
more candidate time. Wall-clock jumps do not extend the running monotonic deadline.
No monotonic timestamp is persisted as a portable reboot deadline. Recovery has
its own reviewed bounded attempt/diagnostic policy; unresolved recovery enters
recovery-failed rather than looping, disabling PF or fabricating restored state.

## State, NAT and exposure

Typed access semantics are first matching enabled rule, otherwise deny; replies
use the resulting state policy. Lowering must independently establish ingress/
egress behavior, state creation and IPv4 source/destination translation order.
No ad hoc native snippet, hostname expansion or automatic NAT/pass coupling.
The 2026-10-20 maintainer amendment selects stock PF state/control behavior.
Ordinary first-match access rules govern fresh admission; established state and
associated errors are processed before them. Stronger pre-state type/code,
fragmented-ND and complete MLD validation guarantees are long-term Core #97 work,
not current compiler blockers or claims. See the
[baseline and deferred controls](filter-preview-enforcement-gap.md).

A publication is one linked original tuple, translated tuple and exact access
rule. Show public listener/route/management conflicts and both packet tuples.
Hairpin/reflection, dynamic source addresses, NAT64, binat, routing domains and
HA are unsupported in this first profile and refuse rather than approximate.

Activation and rollback reload PF and then clear all states as distinct checked
stages. A temporary interval can exist between them; test it and report the
observed stage. An incomplete state clear cannot become awaiting-confirmation.
Completed rollback does not restore old TCP/NAT sessions or undo traffic during
the candidate window. The native privilege/recovery spike must select an adequate
fixed primitive or amend this design if interruption safety cannot be met.

## Fresh management confirmation

The old browser session, successful loopback API request, HTTP keep-alive,
pre-change SSH tunnel or an automated probe is insufficient. The guardian issues
a single-use challenge only after observing completed activation. A separately
trusted verifier must corroborate a newly established authenticated transport over
the exact planned address family/source scope/destination/interface profile,
then return a short-lived job/epoch/candidate-bound receipt. Explicit confirmation
must also be authenticated and admitted before the original deadline. Admission
does not mean durable success; admitted settlement may finish afterward without a
competing rollback under the watchdog/boot contract above.

The current loopback development API cannot prove the remote origin of an SSH
tunnel. Forwarded headers and client-supplied addresses are never substituted.
The adopted first direction uses direct trusted-LAN HTTPS/TCP, TLS 1.3, locally
trusted server identity and fresh administrator authentication on a new full
postactivation TCP/TLS connection. SSH remains disabled by default. A resumed TLS
session or 0-RTT request is not path proof. No certificate, credential or listener
is created by this direction. Core #45 must resolve the actual verifier and its authority, replay,
proxy/local-origin, session and failure tests before an apply endpoint ships.
If trustworthy proof is unavailable, remote confirmation is unavailable and the
change recovers; no fallback to the old connection. Local-console recovery is a
separate explicitly authorized path, not a remotely asserted flag.

## Boot and consumer boundaries

Boot must resolve the durable confirmed record before managed forwarding/services
start. A fixed recovery-first hook loads confirmed intent and verifies policy;
unknown/missing storage or recovery failure enters a documented local-recovery
mode, not an allow-all configuration. Actual ordering, already-enabled PF and
failure behavior require native boot tests and later packaging review. M1 startup
is unchanged and no rc.d service is installed by this packet.

JSON/CLI/Console share [change plans v1](../../contracts/change-plans-v1.md).
Render full-page/no-JS review/confirm/status before HTMX enhancement. Escape all
native diagnostics into bounded classified messages; never return keys, journal
paths, raw traffic or recovery capabilities. Transport loss preserves an unknown
job outcome, with an explicit same-job status read. No automatic fresh apply.
