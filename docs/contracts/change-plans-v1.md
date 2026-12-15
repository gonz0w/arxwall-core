# Policy plans and change jobs v1 proposal

Status: **Proposed public planning and change operations.** The separate
[confirmed policy read](planning-authority-v1.md) has opt-in backend source.
The commissioned build exposes the read by explicit selection. The
[Console change relay](firewall-console-v1.md) connects a separately authorized
subset to the existing LAN verifier.
Date: 2026-10-16. Tracks Core #44. Related [policy v1](policy-v1.md),
[M2 EDD](../milestones/M2/EDD.md), [recovery ADR](../adr/0026-policy-recovery-transaction.md).
M1 credentials/endpoints/capabilities are not promoted by this proposal.

## Authority and common envelope

Use authenticated backend JSON under `/api/v1`. M1 read credentials remain read
only. Explicitly provisioned `policy:plan`, `policy:apply`, `policy:confirm` and
`policy:read` scopes must be separately reviewed with guardian caller admission
before any runtime grant. Loopback is not authorization; Console keeps separate
browser sessions, Host/Origin checks and CSRF on every mutation form. Never expose
a backend credential or recovery/path capability in HTML, URLs or ordinary logs.
No remote management listener or new credential is created by this document.

All responses are no-store version-1 objects. IDs are server-generated 32-byte
random lowercase hexadecimal strings, not authority. `revision` and artifact
hashes use the `sha256:<64 lowercase hex>` spelling. Authority is the exact
`{epoch,sequence,confirmed_revision}` tuple: epoch is a server-generated 32-byte
hex context, sequence is a canonical unsigned-64 decimal **string** incremented
when durable arming or a confirmed/recovered commit is published, never a JSON
floating number. Transient stage changes do not increment it; overflow blocks
new mutations rather than wrapping. A reboot
or reconstructed authority context changes epoch. Never reuse an old tuple.
Observation generations/native PF generations are distinct fields and namespaces.

Reject unknown/duplicate fields and invalid canonical types; no arbitrary paths,
commands, native tickets or raw PF. Bound decoded policy input at 256 KiB, other
requests at 8 KiB, read responses at 2 MiB and opaque proof material at 4 KiB.
Enforce transport/header limits and existing Host/Origin rules before dispatch;
authenticate/authorize before returning policy-validation details. Enforce method,
media type and body bounds before decoding. Errors use version 1 and
`error:{code,message}` with fixed bounded public text, no native stderr or paths.
An authorized error after durable job registration may also include top-level
`job_id`; absence means no registered job is being identified, not proof that a
lost earlier request made no change.

## Proposed operations

| Operation | Required input and result |
|---|---|
| `POST /api/v1/policy-plans` | `version`, `expected_authority`, `policy`; scope policy:plan. Return 201 immutable plan, or typed refusal; no native mutation |
| `GET /api/v1/policy-plans/{id}` | policy:read; exact stored plan or 404/410, never rebase or substitute current |
| `POST /api/v1/policy-plans/{id}/apply` | `version`, `expected_authority`, `candidate_revision`, `idempotency_key`, `acknowledge_disconnect_all_states:true`; scope policy:apply. Return 202 one job only after durable registration, or refusal/no-op |
| `POST /api/v1/policy-job-lookups` | `version`, `operation` (`apply` or `confirm`), `target_id`, `idempotency_key`; policy:read, same principal. Read an existing registration/result without creating work; 404 means no retained registration, 503 means unknown/unreadable, never implicit success |
| `GET /api/v1/policy-jobs/{id}` | policy:read; actual job, stage, observed/confirmed/persistent identities, recovery condition and unknown outcomes |
| `POST /api/v1/policy-jobs/{id}/path-challenge` | `version`, `candidate_revision`; policy:confirm, only after verified activation. Return a bounded single-use challenge for the separately qualified verifier; never an auto-confirm |
| `POST /api/v1/policy-jobs/{id}/confirm` | `version`, `expected_authority`, `candidate_revision`, `reachability_receipt`, `idempotency_key`; policy:confirm and explicit operator action. Return 200 durable confirmed job or typed refusal, never extend deadline |

An idempotency key is 32-byte random hex, scoped to principal and operation. Bind
it to exact normalized request, target ID, epoch and candidate. Same key/same
request reads the same result/job; same key/different request is 409 conflict.
Retain records for the lifetime of referenced jobs plus a bounded documented
terminal retention period of at least 24 hours; unexpired unknown outcomes cannot
be evicted to make a replay a new apply. After eviction, old job/epoch keys fail
explicitly and never create a replacement transaction. Concurrent distinct apply
keys conflict; they do not queue or coalesce. Resolve a registered identical
request before repeating stale-authority or consumed-proof checks, so the original
result remains readable; authorization and exact principal/request binding still
apply. A lost response uses the read-only same-job/idempotency lookup. A new
submission requires explicit operator action and current valid preconditions;
neither a lookup nor a transport retry silently creates replacement work.

## Plan

A plan has `version`, `id`, `created_at`, `expires_at` (canonical UTC timestamps),
`expected_authority`, `candidate_revision`, `compiler_profile`, `artifact_digest`,
`native_binding`, `management_path`, `changes`, `exposures`, `warnings`,
`activation_available`, `refusal_reasons`, `state_policy`, `confirmation_seconds`.
`state_policy` is exactly `disconnect-all`; `confirmation_seconds` is integer 120.
Expiration is five minutes from creation and also bounded by same-boot monotonic
age; a wall-clock rollback cannot revive a plan. Plans are not persisted across
an authority/boot context reset. They contain no challenge or confirmation proof.

`native_binding` records exact native profile/boot context, PF generation plus
configuration fingerprint, topology fingerprint and confirmed-bundle hash.
`changes` is a bounded semantic/rendered diff referencing stable object IDs and
an inspectable escaped artifact; no trusted HTML. Every exposure entry names its
translation/access IDs, family/protocol, source scope and original/translated
address/port tuple. Analysis uncertainty sets activation unavailable with a reason;
it cannot become a misleading empty/zero exposure result. Preview availability
is distinct from readiness to activate. `refusal_reasons` is empty only when
activation is available; otherwise it contains one or more classified values
such as `management_path_unqualified`, `ownership_unqualified`,
`recovery_unavailable`, `storage_profile_unqualified`, `native_validation_failed`
or `topology_unsupported`.

All authority/native/compiler/artifact/path bindings are rechecked under the
guardian lock before arming. Stale/expired input is refused rather than updated.
An exactly current no-op returns 200 with `outcome:"no-op"` and actual authority;
it creates no job/deadline, does not reload or flush states and does not silently
persist an unconfirmed policy. A no-op still needs complete ownership/drift checks.

## Job and confirmation

A job has `version`, `id`, `plan_id`, `candidate_revision`, `previous_revision`,
`authority`, `stage`, `outcome`, `active_revision`, `confirmed_revision`,
`persistent_revision`, `native_observation`, `recovery`, `confirmation` and
`updated_at`. Stages are exactly those in the [EDD state table](../milestones/M2/EDD.md#durable-state-machine).
`outcome` is `pending`, `confirmed`, `recovered`, `failed` or `unknown`.
Unknown active/native/persistent information is null with a classified reason;
never copied from desired intent. UTC labels are diagnostic; the guardian's
same-boot monotonic deadline decides acceptance and reports bounded remaining
milliseconds or null when unavailable. No persisted monotonic value crosses reboot.

A challenge binds job ID, current authority epoch/sequence, exact candidate,
planned management path and one verifier attempt. It expires within the original
guardian deadline and at most 30 seconds after issue; issuing another challenge
revokes the prior one, without extending apply time. The verifier's authenticated
receipt must name a new connection established after completed activation,
corroborate the planned path and bind the operator/job/candidate/context. Only
the guardian validates and consumes it. It is never a Core “reachable:true” flag.
Exact private encoding, key ownership, transport/session evidence and native
verifier admission remain a blocking Core #45 decision; this contract asserts
required semantics, not an existing capability.

Successful path verification does not confirm a policy. An explicit authenticated
confirm must be admitted before expiry and the guardian must durably publish the
confirmed commit before returning success. Under the source-adopted 2026-10-22
[watchdog/boot amendment](../adr/0029-guardian-watchdog-boot.md), expiry wins if no
confirmation was admitted before the deadline. Timely admission enters committing;
durable settlement may finish afterward without competing rollback. Admission is
not confirmed success. Unknown outcome stays unknown, with no replacement apply.
Only known completed synchronous progress may feed the watchdog; no feeder may
run independently while native work is blocked/uncertain. The hardware period is
not a new overall durable-settlement deadline. The reset/storage/boot arbiter must
be concretely reviewed and natively
qualified before this operation is available. Unknown durable ordering reports
unknown/recovery-required, not a fabricated confirmed/recovered outcome.
Repeated confirm with the original idempotency key reads the same result. A
stale/consumed/foreign proof, wrong job/revision/epoch/path or an old management
session cannot confirm. Local-console recovery is not remotely selectable.

## Refusals and compatibility

| HTTP | Codes |
|---|---|
| 400 | `invalid_request`, `invalid_policy`, `acknowledgement_required` |
| 401 / 403 | `authentication_required` / `operation_forbidden` |
| 404 / 410 | `plan_not_found`, `job_not_found` / `plan_expired`, `job_expired` |
| 409 | `stale_authority`, `native_drift`, `apply_in_progress`, `idempotency_conflict`, `confirmation_unavailable`, `confirmation_expired` |
| 413 / 415 | `request_too_large` / `unsupported_media_type` |
| 422 | `unsupported_profile`, `policy_conflict`, `native_validation_failed` |
| 503 | `recovery_unavailable`, `recovery_required`, `storage_unavailable`, `native_outcome_unknown` |

Errors after arming do not imply that nothing changed. Include the authorized
job ID and require status inspection; guardian recovery continues independently.
Do not return success while outcome is unknown. Existing M1 reads remain valid
and read-only when mutation capabilities are absent. Old servers may return
404; clients show unavailable, never fall back to local native execution.
