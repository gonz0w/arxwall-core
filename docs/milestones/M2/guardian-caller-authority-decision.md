# Guardian pre-apply authorization source contract

Status: **Source contract and caller component independently reviewed.** The
[V2 consumer checkpoint](guardian-v2-plan-source.md) connects the actual retained
plan and consumed grant to durable preparation; installed admission stays closed.
The earlier pending product-decision question in this file is
superseded by the maintainer's direction to implement #45/#47 using the existing
enrolled operator, independent guardian verification and an exact-action one-use
grant. Core is a relay; M1 remains read-only. Installed admission stays closed.
Tracks [Core #45](https://github.com/gonz0w/arxwall-core/issues/45) and
[#47](https://github.com/gonz0w/arxwall-core/issues/47), within held Draft104.
No account, key, permission service, port, listener, native operation or deployment
is authorized or implemented by this document.

## Required order and authority

1. The actual current-confirmed install owner retains its original installed-map
   ticket, complete ordered labels and sole-writer/old-producer lineage. A parsed
   authority record, Core credential, `getpeereid`, a digest or supplied Boolean
   cannot construct this owner. Establishing the review path must not reload PF
   or clear states before the operator has acknowledged that disconnection.
2. The guardian accepts only bounded typed policy/facts and existing change-plan
   fields from the separately confined Core relay. Supplied facts are declared
   compiler DATA only: the actual current/native/topology context must come from
   independently corroborated guardian-owned observations, never Core's claims.
   It copies and validates the complete normalized request, generates plan/job/request/reserved-commit IDs,
   binds the idempotency-key digest, and invokes the actual fixed compiler. The
   current compiler's original zero-exit/reap, complete frame/EOF and known
   descriptor closure must precede access to its immutable DATA. Core cannot
   supply a PF artifact, compiler receipt or independent topology observation.
3. The same guardian owner retains the complete actual compiler DATA and exact
   current context while the existing independent verifier presents the review
   described below. The operator authenticates afresh with the existing enrolled
   administrator secret and explicitly acknowledges applying this exact change
   **and disconnecting all states**. The secret never passes through Core.
4. A nontransferable, process-private grant becomes usable only after that actual
   verifier child has returned the matching authenticated result, exited zero,
   been reaped by its original parent, and every original listener/channel/
   accepted/credential descriptor has a known once-close outcome. Pending or
   uncertain retirement is not a grant. The grant is bound to that actual review
   owner, install owner, compiler DATA lifetime, plan, action and current context.
5. `install_prepare_job` must consume this grant **before its first candidate or
   armed-record write**. Under the same serialization it rechecks the actual
   current owner, retained compiler DATA, exact normalized request and context,
   expiry, enrollment, unchanged IDs and disconnect acknowledgement. Consumption
   is irreversible before any preparation effect; a later failure does not refund
   the grant. Only then may existing candidate/readback/durability preparation and
   watchdog arming/activation proceed. Core's apply request cannot skip this step.
6. After actual activation, require the existing separate fresh direct-LAN TCP/TLS
   confirmation before the original 120-second deadline. Pre-apply authentication,
   its socket, result, receipt or grant cannot confirm a candidate. Existing durable
   COMMITTING settlement remains governed by [ADR0029](../../adr/0029-guardian-watchdog-boot.md).

The [public change-plan contract](../../contracts/change-plans-v1.md) remains the
external boundary. In particular, authorization must cover the actual normalized
request and context, not merely the string shown by a compromised Core. The
trusted compiler produces canonical policy, declared facts, PF and review; their
self-consistency is not caller authority or proof of an independently observed
physical topology. If any required actual current-context/topology/hardware owner
is unavailable, refuse preparation rather than fill its place with supplied data.

## Trusted review and fixed HTTP role

Use the existing `_arxverify` executable/principal, enrolled verifier, protected
certificate/key custody and independently bound management endpoint. Add a fixed
pre-apply role to that leaf; do not reuse Core/M1 authentication or introduce a
new actor, key, public port or generic permission service. Its inherited roles
remain control fd3, actual accepted TCP fd4, certificate-RO fd5 and key-RO fd6,
with the existing child-only stdio, permanent identity drop and closed native gate.
Only the private actual guardian bootstrap selects the role. Client bytes or an
argv/environment mode cannot issue a positive owner.

The review listener is fresh and guardian-owned on the already selected confirmed
management tuple. No socket adoption, REUSEADDR/REUSEPORT or new port fallback is
allowed. The actual current-confirmed PF map derives the tuple/rule membership;
actual accepted peer/local tuple and PF ingress checks bracket authorization.
This is LAN-path corroboration, not proof of physical operator location or no
relay. A busy endpoint refuses. The existing single-attempt map scan needs two
fixed lifetime slots, confirmed-review and candidate-confirmation, each bracketed
by its own original live ticket probes. Reusing/resetting a spent or uncertain
scan is forbidden. No new pre-review state clear may manufacture freshness.

The leaf receives the complete actual ARXCB01 bundle before servicing its one
HTTP request. The private parent/child transport must pump bounded nonblocking
I/O and original-child retirement without blocking guardian stop/wait work. The
leaf rechecks complete framing, all bounds, bootstrap digest and artifact
consistency; parsed bootstrap bytes alone never create guardian authority.

Authenticate and authorize before disclosing policy, compiler details or current
context. `GET /apply` returns only a generic authentication form and public
challenge (at most 8 KiB), without policy, facts, identity/context details or
validation diagnostics. Each detail request independently authenticates the
existing operator using same-origin POST, secret and current challenge; there is
no new session, cookie, bearer capability or permission service. Never put the
secret in URLs or copy it into the returned document. Fixed authenticated views
are:

| Request | Trusted content and maximum response body |
| --- | --- |
| `POST /apply/view`, `action=view`, `view=summary` | Escaped semantic HTML, at most 8 KiB: actual authority/confirmed revision, plan/candidate/bundle, native and topology binding identities, exact operation, explicit all-state disconnect warning, expiry and authenticated POST forms for all four artifacts |
| `POST /apply/view`, `action=view`, `view=policy` | Exact compiler canonical policy, at most 256 KiB |
| `POST /apply/view`, `action=view`, `view=facts` | Exact declared facts, at most 64 KiB; explicitly labelled supplied/declared, never independent observation |
| `POST /apply/view`, `action=view`, `view=pf` | Exact compiler PF DATA, at most 1 MiB |
| `POST /apply/view`, `action=view`, `view=review` | Complete compiler review DATA, at most 2 MiB |
| `POST /apply`, `action=apply` | Fresh secret, challenge and `disconnect=all-states`; no positive default or omitted acknowledgement |

Each view POST has exactly secret/challenge/action/view; apply POST instead has
exactly secret/challenge/action/disconnect. Invalid authentication returns a
uniform refusal without artifact or validation detail. An authenticated read
cannot create an apply grant, consume the apply acknowledgement or allow Core to
read policy without its separately authorized public read boundary. A still-live
issue may serve multiple independently authenticated views after each original
child is known retired; only one explicit authenticated apply result can consume
that issue. Reissue invalidates all old view/apply challenges.

The output bundle can exceed 2 MiB; it must not become one oversized HTTP reply.
Each response retains the public 2 MiB ceiling, with no truncated review portrayed
as complete. Artifact bodies are fixed text/JSON, never executable HTML; summary
values are escaped. Use no-store/nosniff, a fixed local CSP, no cookies, redirects,
forwarded identity, remote assets or credentials in query strings. Generic GET and
authenticated artifact reads never grant apply. The implementation cannot prove a
human read every view and must not
claim that it can; POST binds all exact artifacts nevertheless.

Retain fixed HTTP/1.1, exact local Host/Origin, method/path/content type and fresh
TLS rules from the existing independent leaf. Each plaintext request is at most
4096 bytes and each POST body at most 256 bytes; the four fixed form fields fit
that bound. Reject extra/duplicate/unknown form fields, query strings, pipelining
and application bodies outside the exact role. Standard parsed HTTP normalization
is not strict original application-wire framing proof; preserve that existing
qualification gap. Public API request/response limits are unchanged.

Plan lifetime is at most five minutes in the original boot's monotonic clock.
Each issue lasts at most 30 seconds, capped by plan expiry. Check expiry at the
actual response/result commitment barrier, with equality expired, including after
PF ingress/current-context reads. Reissue revokes the old nonce/listener first,
then requires known original-child/descriptor retirement before creating another.
No issue resurrects a spent nonce or extends plan expiry. Keep at most 16 issued
nonces and at most 16 total verifier children across both pre-apply and final
confirmation for this job; retain nonce history across both roles in one actual
job-owned budget/history object carried through review, grant, prepared job and
activation. Two role-local static counters or copied/reset history cannot enforce
this bound. A slot is spent before actual birth and unknown birth is never
refunded. At least TWO child slots and ONE fresh nonce/issue slot must remain
before consuming the grant for activation: the ordinary final flow needs a fresh
GET child for its form/challenge and a separate fresh POST child for explicit
confirmation. Refuse before mutation if either reservation is unavailable. Final reissue
continues to share the original apply deadline and remaining total budget; neither
phase resets it. These are source ceilings, not aggregate RSS/native evidence.

## Private pre-apply wire freeze

The legacy final-confirm bootstrap **528 bytes**, result **41 bytes** and ACK
**41 bytes**, including ARXVL01/ARXVA01/ARXVS01 meanings and its requirement that
enrollment epoch equal outer authority epoch, stay byte-for-byte compatible. Do
not silently weaken that parser or its mutation tests. They cannot encode
pre-apply approval.

For an actual V2 store/plan, use explicit **ARXVL02** final bootstrap, **ARXVA02**
result and **ARXVS02** ACK, with the SAME 528/41/41 geometry. This V2 bootstrap
retains outer current boot/authority epoch and the existing initial-commit field;
ARXAV01 already embeds immutable enrollment epoch. Only V2 parses its verifier
against the embedded enrollment epoch plus bootstrap initial commit, and the
actual guardian corroborates the whole protected 104-byte enrollment record.
The actual protocol version comes only from the real V2 store/plan/activation,
never a caller flag. Native sender and Go leaf must require matching role/version
through bootstrap/result/ACK; cross-version, unknown or stale frames refuse.
Legacy01 behavior remains available only through its existing actual legacy
owner, not an alternate way to bypass V2 grant/storage requirements.

The new pre-apply bootstrap is an **840-byte fixed header followed immediately by
one complete ARXCB01 bundle**. All integers are unsigned big-endian; all IDs and
hashes below are raw 32-byte values. Reserved bytes are zero. Bounds are checked
before allocation, slicing, hashing or copy. No trailing bytes are allowed in
this one bootstrap; persistent control-channel bytes are not mistaken for EOF.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | Magic `ARXPL02` plus LF (`415258504c30320a`); actual V2 plan only |
| 8 | 32 | Fresh nonzero guardian nonce |
| 40 | 32 | Actual current authority epoch |
| 72 | 8 | Actual authority sequence; zero is valid for the initial confirmed owner; refuse unless reserving the existing next two durable sequence transitions cannot overflow |
| 80 | 32 | Current confirmed revision |
| 112 | 32 | Current confirmed bundle |
| 144 | 32 | Guardian plan ID |
| 176 | 32 | Guardian request ID |
| 208 | 32 | Reserved guardian job ID |
| 240 | 32 | Reserved commit ID |
| 272 | 32 | Digest of the exact validated idempotency key |
| 304 | 32 | Digest of the complete normalized apply request, including disconnect acknowledgement |
| 336 | 32 | Actual candidate revision |
| 368 | 32 | Actual candidate bundle |
| 400 | 64 | Existing exact NUL-padded compiler profile |
| 464 | 32 | SHA256 of the exact candidate PF artifact |
| 496 | 32 | SHA256 of the entire retained ARXCB01 frame |
| 528 | 32 | SHA256 of the complete exact current protected V2 selector; retained unchanged into V2 expected-selector binding |
| 560 | 32 | Actual existing native-binding fingerprint |
| 592 | 32 | Actual independently supplied topology-binding fingerprint; no caller/facts substitute |
| 624 | 32 | Existing canonical management path-wire, derived from the actual confirmed map |
| 656 | 4 | Complete ARXCB01 byte length |
| 660 | 4 | Reserved zero |
| 664 | 8 | Operation byte 1 (apply), disconnect byte 1 (all states), six reserved zero bytes |
| 672 | 8 | Original plan-created monotonic nanoseconds |
| 680 | 8 | Original plan-expiry monotonic nanoseconds |
| 688 | 8 | This issue's monotonic nanoseconds |
| 696 | 8 | This issue's expiry monotonic nanoseconds |
| 704 | 32 | Exact-action digest below |
| 736 | 104 | Existing immutable enrolled ARXAV01 record, carrying its own enrollment epoch and initial commit, which may differ from the current authority epoch |

ARXCB01 retains its existing 24-byte frame and four lengths, in order: canonical
policy at most 256 KiB, declared facts at most 64 KiB, PF at most 1 MiB and complete
review at most 2 MiB. The complete bound is
`24 + 256*1024 + 64*1024 + 1024*1024 + 2048*1024` bytes. A 64-bit checked sum
must equal the declared length and available bytes. No field can supply a path,
FD, native ticket, command, UID, verifier receipt or permission bit.

ARXAV01 embeds immutable enrollment epoch and initial-commit fields. The leaf
parses it against those embedded enrollment fields, not header40's current boot/
authority epoch. The actual guardian must compare the complete record to the SAME
protected enrolled record retained by its actual owner; parsing or equality with
caller bytes cannot issue enrollment authority. A later authority epoch must not
silently rotate/reset the enrollment verifier.

The exact-action digest is base SHA256 over the following concatenation, with
no inserted separators:

1. ASCII `arxwall-preapply-action-v1` followed by LF;
2. header bytes `[8,704)`;
3. header bytes `[736,840)`;
4. every byte of the complete actual ARXCB01 frame.

The private normalized-input digest at304 is exactly base SHA256 over ASCII
`arxwall-preapply-request-v2` plus LF, BEu32 canonical-policy length, BEu32
supplied-facts length, exact actual compiler canonical-policy bytes, exact declared
facts bytes, expected-selector32, actual-native-binding32, actual-topology-binding32,
and bytes `{1,1}` for apply/all-state-disconnect. The private key digest at272 is
SHA256 over ASCII `arxwall-preapply-key-v1` plus LF, BEu32(64), then the exact
validated 64 lowercase hexadecimal ASCII key bytes, NEVER its decoded32 form.
These private encodings do not implement/claim public HTTP normalization or lookup
admission. No supplied digest can replace the actual root plan/context producer.
The wire-literal fixtures may use explicit fixed digest DATA; producer-domain
vectors independently check the actual normalized-input/key derivation.

The actual operator principal binding retained in V2 is SHA256 of the complete
protected 104-byte enrolled record, supplied only by the actual authenticated
owner. Store principal/operation/normalized-request/key/job/request-ID/commit/
expected-selector values must be the EXACT pre-authorization values. In
particular, epoch/sequence/bundle are not a substitute for the complete selector
digest, and storage must not generate replacement IDs after authentication.

This binds the nonce, enrollment, authority, IDs, normalized request, artifacts,
context, operation, disconnect acknowledgement, path and original expiries. It is
an integrity/binding value, not authentication or a grant constructor. The parent
must produce it only from its actual private owners and validate it against those
same retained owners. The leaf never accepts an alternate supplied digest as an
authority oracle.

The new child result is exactly **73 bytes**: magic `ARXPA02` plus LF
(`415258504130320a`), nonce32, exact-action-digest32, then disposition byte
1=display only, 2=fresh authenticated explicit apply/disconnect, 3=denied. The
parent's private receipt is exactly **73 bytes**: magic `ARXPS02` plus LF
(`415258505330320a`), same nonce and digest, then 1=matching proof retained for
retirement checks or 2=unavailable. No other code is positive. Full wrong/stale/
replayed/short/oversized frames, invalid I/O counts or any partial I/O error
refuse; neither side retries a positive result after an ambiguous send.

Receipt 1 is only historical acknowledgement that the parent retained the matching
proof. It is **not** a grant, registered job, armed watchdog, apply success or
final confirmation. It lets the child close its private exchange and report
“authorization received; apply not yet registered” before exiting. The parent may
issue the opaque grant only after the original zero-exit/reap and known once-close
checks, avoiding a receipt/retirement deadlock. Public `apply` success/202 still
requires existing durable registration; it cannot be inferred from this page.

## Private API and immutable review lifetime

Freeze these composition interfaces before production edits (names may receive
mechanical repository-style adjustments, not changed authority):

```c
struct arx_guardian_preapply;
struct arx_guardian_apply_grant;
struct arx_guardian_install_owner;
struct arx_guardian_prepared_job;

/* Private actual-owner call only: creates at most one review owner. Bounded
 * typed intent has already been copied; no PF/path/FD/nonce/proof inputs. */
struct arx_guardian_preapply *arx_guardian_preapply_open(
    struct arx_guardian_install_owner *);
/* Nonblocking event-loop progress; stop/retirement remain pollable on failure. */
int arx_guardian_preapply_step(struct arx_guardian_preapply *);
int arx_guardian_preapply_stop(struct arx_guardian_preapply *);
int arx_guardian_preapply_retired(struct arx_guardian_preapply *);
/* NULL until same actual authenticated child is known retired and all context
 * remains current; a returned pointer is opaque/nonserializable, not a receipt. */
struct arx_guardian_apply_grant *arx_guardian_preapply_grant(
    struct arx_guardian_preapply *);
/* Consume actual same-owner grant before ANY candidate/armed record write.
 * IDs come from retained reviewed intent; do not accept replacements here. */
const struct arx_guardian_prepared_job *arx_guardian_install_prepare_job(
    struct arx_guardian_install_owner *, struct arx_guardian_apply_grant *);
```

The implementation uses at most4096 archived actual preapply/grant/resource
records per guardian process, matching the actual compiler-attempt ceiling, and
ONE shared active review/profile/transport workspace. Reuse requires the prior
owner's known physical retirement and consumed or revoked grant; retain its old
PID, FD, once-close, per-issue listener/nonce/time and resource histories. This is
an engineering attempt ceiling, not disk-retention policy, aggregate RSS proof or
permission to reset an uncertain owner.

The actual intent admission and compiler owner must retain the same full copied
normalized request and immutable ARXCB01 DATA through grant consumption and durable
candidate preparation. They cannot be reconstructed from a hash, global “current
plan” Boolean, public IDs, a supplied source buffer or a parsed record. If the
compiler needs a private owner handle to support this lifetime, refactor the
actual child/output owner rather than add a fake receipt issuer. Each actual compiler attempt remains one-shot and borrowed DATA cannot outlive
that attempt's current workspace; a newer attempt never aliases a stale owner.

The consumer rechecks compiler/current install owners before and after exact
candidate.baseline copying/readback/durability, and releases the retained DATA
only after the original producer no longer has a consumer. No writable alias or
unnecessary disk spool is needed. A const view cannot outlive its actual owner.
The pre-apply grant must also be rejected for a different owner/job/request,
replaced context, missing topology/enrollment, expired plan, unsafe retirement,
consumed attempt or a final-confirm owner. No public grant constructor/export,
serialized grant, generic verifier callback or positive default provider exists.

## Crash, replay and retained evidence

- Before usable grant consumption: no candidate/armed write, PF reload, state
  clear or watchdog arm is permitted. Failed authentication/GET never mutates PF.
  Revoke on cancellation/expiry; retain unknown child/close ownership and prevent
  replacement. These checks never delay an already armed recovery path.
- Consume the actual grant once before the first preparation effect. Short write,
  full write plus error, failed fsync/readback/close or lost acknowledgement leaves
  that grant spent and the original preparation owner uncertain. Never retry by
  constructing a second grant/owner or treating bytes as unchanged evidence.
- A crash loses all in-memory review/grant authority. Parsed durable bytes, free
  locks, process-list absence, an operator assertion or reused IDs cannot restore
  it. Existing qualified boot/recovery owners must resolve any partial durable
  preparation before new work. No cleanup/reset/delete/fencing authority is added.
- A pre-admission API call need not have durably burned a job if no durable write
  completed. Do not claim a journal can remember every crashed local attempt.
  The mandatory public idempotency/unknown-outcome retention rule still applies:
  registered identical requests are read-only lookups, changed requests conflict,
  and unknown outcomes never become new mutation through eviction or restart.
  The at-least-24-hour terminal retention/old-epoch refusal provider is not supplied
  by this volatile grant. Until real storage/rollover composition meets the public
  contract, writable public admission remains closed; no detached cache simulates it.
- Final confirmation always uses a new postactivation TCP/TLS child, fresh role-
  specific challenge and actual candidate-map ingress. The pre-apply secret proof,
  display, receipt and grant cannot be promoted into final confirmation. Durable
  commit/rollback settlement is unchanged.

## Minimum independent failure expectations

Freeze independent literal frames/digests before their corresponding code tests;
expected bytes must not be generated with the production encoder. At minimum:

- Exact 840 header offsets/flags, four artifact lengths and full frame hash;
  zero/reserved/overflow/short/extra inputs; each authority/ID/request/context/
  artifact/enrollment/path/operation/disconnect/time mutation changes or refuses
  the exact-action binding. Initial authority sequence0 is accepted; reservation
  overflow refuses. Distinct current-authority and immutable enrollment epochs
  are accepted only with the actual protected enrollment owner. A digest match
  alone cannot create an owner or grant.
- Actual trusted views use retained compiler bytes, including maximum 2 MiB review
  with no truncation and a total bundle exceeding 2 MiB; supplied Core labels,
  claims, PF, topology, receipts and changed buffers do not affect them. Declared
  facts remain labelled; unavailable actual context refuses preparation.
- GET/display/wrong secret/missing or changed disconnect acknowledgement, foreign
  nonce, old issue, cross-role 41/73/528 frame, changed action digest and duplicate
  result never create usable grant. Generic GET and failed view authentication
  reveal no policy, facts, validation or context. Every artifact/summary POST must
  independently authenticate before disclosure. No secret enters Core, logs or
  public IDs.
- Authentication alone is insufficient while original wait/close/EOF identity is
  unknown. Each failure retains original ownership; once-close attempts and once
  signal/wait histories cannot reset. Final data cannot stand in for physical
  retirement. Receipt 1 does not unlock preparation or indicate durable success.
- An authenticated matching result followed by original zero exit/reap and all
  known closes can make only its same-owner grant available. Foreign/copy/stale
  grant, context change, exact-expiry boundary, consumed grant and a second call
  touch no candidate/armed write. A failure at the first preparation write spends
  the grant and cannot be replayed as a new operation.
- Zero PF mutation/state-clear calls before grant consumption; known child cleanup
  before review-listener reuse; at most 16 combined children and no nonce ABA;
  no reissue or pre-apply work extends plan/apply deadlines. Pre-apply proof never
  bypasses fresh postactivation confirmation or changes legacy01 528/41 literals.
  New02 uses the same geometry but refuses01/02 mixed bootstrap/result/ACK and
  accepts distinct current/enrollment epochs only through actual V2 ownership.
- Portable checks use only fixed synthetic/public fixtures and completely
  intercepted OS boundaries. Actual TLS, secret generation/provisioning, account/
  socket/native PF/watchdog/process operations and self-hosted CI remain held.

## Implementation and qualification boundary

This freeze is source work within the already selected trust model, not a pending
choice to give Core autonomous activation. First implement the same-owner grant
and prepare-before-write connection plus the private leaf role, with independent
source/fixture review and permitted focused checks. Do not call that a usable
firewall or open a default provider before its real dependencies exist.

Remaining real prerequisites include the actual Core typed caller/intent owner,
current installed-map/old-producer lineage, independently observed context,
qualified operator enrollment and endpoint/certificate custody, fixed compiler and
verifier executable/loader/principal/syscall/resource closure, hardware/watchdog
period, durable idempotency/rollover and boot recovery, and target acceptance.
They are not created by this encoding. The retained 7.9/amd64 source profile is not
OpenBSD8.0 qualification. [Durable rollover](guardian-rollover-decision.md) and
actual native evidence remain separate; no new generic platform or authority
service is proposed to hide these gaps. No CI, #63 write, account, credential,
permission/security change, native operation or deployment follows from this
source contract.
