# Repeated guardian jobs: V2 source contract freeze

Status: **storage source candidate awaiting independent final review**. The
concrete contract/header were independently reviewed before production edits;
the actual reader/writer and focused intercepted storage fixture are now present.
Tracks [Core#45](https://github.com/gonz0w/arxwall-core/issues/45) and
[#47](https://github.com/gonz0w/arxwall-core/issues/47) in held Draft104; fresh
commissioning remains linked to [#63](https://github.com/gonz0w/arxwall-core/issues/63).
Parent authorization on2026-10-23 permits ordinary repeated-job implementation
under the ORIGINAL bounded runtime-retention contract, including at least24 hours
and referenced/unknown/replay protection. It does **not** adopt no-expiry retention.
All installed gates remain false; source checks are not native qualification.

The earlier no-delete/full-block proposal was UNADOPTED and is superseded, not an
implementation or policy precedent. Its exact text remains in Git at
`3965190050c3b34a05a70703e34078e833aec2ea`, file SHA256
`03997262e41d24a349f8ea0dd2d59cbbe78982833ec1c1f681783c0a82250bfe`.
Historical development receipts/artifacts are outside every runtime-retention
operation below. Existing V1 code, literals and evidence stay intact.

## Scope and finite engineering profile

Deliver actual job2 after a known CF or RF without resetting an initial owner,
compiler/LAN singleton, PID, descriptor or attempt flag. Use the actual protected
store, immutable pending/terminal objects, one atomic selector, actual installed
successor map and distinct per-job children. No generic storage/custody service,
client paths, command strings, transferable map/authorization records or new actor.

| Source ceiling | Bound and basis |
|---|---|
| Per-process attempt contexts |4096 including failures, shared with the compiler source ceiling; one active job/workspace. Do not reset/recycle opaque handles or original metadata. At this ceiling refuse new work until a separately qualified clean guardian restart; disk-history retention is independent |
| Generation directories |16384; includes pending, terminal and boot checkpoints. Bounded enumeration probes one extra entry and refuses overflow |
| Confirmation registrations |4096, one actual consumed confirmation identity per job; no fabricated public idempotency key |
| Runtime logical bytes |1GiB including immutable objects, fixed selector scratch and reserved complete next-job workspace. Full/unknown reservation refuses before registration/arm |
| Existing artifact ceilings |ARXCB01 maximum3473432 bytes; generated PF/input1MiB; compiler request327696 bytes; no truncation or increased policy/rule ceilings |
| Fixed V2 records |Enrollment512, manifest1536, selector160, confirmation256 bytes; exact sizes, no native struct dumps or trailing bytes |
| Retention |24 known hours minimum; clean-boundary eligibility and reference/unknown protection below. No no-expiry amendment |

These are finite source engineering ceilings, not native disk/RSS capacity proof,
a guaranteed apply frequency or permission to grow resource limits. An installed
profile must also qualify filesystem allocation/metadata/reserve overhead and
actual free-space enforcement; logical lengths alone do not prove physical fit.
Bulk compiler/label/output buffers can be released after their actual known copy
or retirement, while original ownership metadata remains until eligible retirement.

## Fixed namespace and immutable records

Use the existing protected `/etc/arxwall/policy-state` owner and a separate V2
format marker. A fresh V2 store has exactly the fixed root leaves `format.record`
(`ARXST02\n`,8 bytes), `enrollment.record`, `initial.baseline`, `initial.input`,
`administrator.verifier`, `current.record`, optional owned `current.pending`,
and protected0700 `generations` and `confirmations` directories. Files are
root:wheel0600, regular, single-link, same filesystem, exact bounded metadata.
Generation names are64 lowercase hex digits derived internally from the SHA256
of their manifest; confirmation names are64 hex digits from the actual job ID.
No client controls a path, filename, directory FD or selected object.

A pending generation contains only `manifest`, `bundle` and `input`: the actual
complete compiler frame and its exact immutable PF slice. A terminal or boot
generation contains only `manifest`. Pending and terminal generations are DISTINCT
sealed immutable objects; terminal references sealed pending. Never append a
terminal result to pending or modify either after sealing. Actual once-created
handles, name/readback and file+directory durability precede selector publication.
An unexpected existing or partial name is not matching-data adoption or freshness.

`enrollment.record` is exactly `ARXEN02\n` at0, original instance ID32 at8,
unchanged initial ARXCF01 record368 at40, and unchanged ARXAV01 verifier104 at408.
Cross-check the initial self-root commit/revision/full bundle/profile and verifier
binding against the actual original baseline and separately protected verifier.
The SHA256 of all512 bytes binds this immutable enrollment. It cannot be rebuilt
from a later current head, matching hashes, empty paths or archive contents.

Manifest bytes, all integers unsigned big-endian:

| Offset | Bytes | Meaning |
|---|---|---|
|0|8|`ARXPG02\n` pending, `ARXTG02\n` terminal, or `ARXBG02\n` boot checkpoint |
|8|32|Original instance ID |
|40|32|Full enrollment-record digest |
|72|32|Actual current boot authority epoch, distinct from enrollment epoch |
|104|8|Authority sequence |
|112|32|Actual job ID; zero only initial boot checkpoint |
|144|32|Enrolled operator principal identity; DATA, not an authorization grant |
|176|32|Actual preapply operation/challenge identity; zero only boot checkpoint |
|208|32|Actual normalized apply-request binding; zero only boot checkpoint |
|240|32|Previous selected checkpoint digest; zero only original initial checkpoint |
|272|32|Sealed pending-generation digest; zero in pending and original initial checkpoint |
|304|32|Selected policy revision |
|336|32|Selected full bundle digest |
|368|32|Selected confirmed/recovered commit |
|400|8|Candidate full bundle size, within existing limit |
|408|8|Selected full bundle size, within existing limit |
|416|8|Terminal same-boot monotonic time; zero before terminal |
|424|8|Reserved zero; no wall-clock age authority |
|432|32|Actual confirmation-record digest, required CF, optional RF, zero pending |
|464|32|Previous bundle's pending-generation digest; zero means immutable initial bundle |
|496|32|Selected bundle's pending-generation digest; zero means immutable initial bundle |
|528|16|Reserved zero |
|544|368|Exact inner ARXAR02 for pending, ARXCF02/ARXRF02 for terminal; unchanged selected historical record for boot |
|912|368|Exact previous selected terminal record, or original initial self-root |
|1280|32|Exact preauthenticated plan ID |
|1312|32|Exact preauthenticated request ID |
|1344|32|Digest of the actual supplied private idempotency key |
|1376|32|Digest of the exact selected160 bytes authenticated before apply |
|1408|32|Exact authenticated action digest |
|1440|32|Exact preauthenticated candidate full-bundle digest |
|1472|64|Reserved zero |

V2 inner records retain the368-byte geometry but use explicit ARXAR02/ARXCF02/
ARXRF02 tags. Their request field at304 is the EXACT preauthenticated request ID;
normalized request digest stays in outer208. V1 tags/semantics/literals are
unchanged; initial ARXCF01 is accepted only as the exact embedded enrollment
self-root. No noninitial V1 head is silently treated as V2.

Pending selects the actual previous policy/commit and reserves the next candidate;
its inner armed sequence is current sequence+1. CF selects candidate; RF selects
previous while retaining failed candidate/job/request under a new recovery commit.
Terminal sequence is armed+1, with overflow refused. Its pending digest and both
inner identities must match the actual sealed pending object exactly. For CF the
selected bundle generation is pending itself; for RF it is the pending object's
previous-bundle reference. No tag-only conversion, candidate-field-as-RF-current,
or first-job1/2 constant survives into the V2 consumer.

A checkpoint embeds the previous selected record and identities, so a historical
predecessor digest is an audit link, not an instruction to traverse an unbounded
chain. Live material references at464/496 and terminal-to-pending references at272
are mandatory dependencies. The reader must validate those dependencies; it must
not require all expired historical predecessors forever or equate a digest with
proven enrollment/exclusive-writer authority.

Selector160: `ARXCS02\n` at0, enrollment digest32 at8, current boot epoch32 at40,
sequence8 at72, kind byte at80 (`P`,`T`,`B`) plus7 zero bytes, complete generation
digest32 at88, selected commit32 at120, reserved8 zero bytes at152. Its exact
contents and referenced generation are reread together under the SAME store
owner. A retained expected selector changes only after this owner's known exact
publication, directory durability and readback; no blind timestamp refresh.

## Real principal, request and confirmation bindings

The single enrolled operator principal is SHA256 of the actual protected104-byte
ARXAV01 corroborated by the guardian/verifier composition. A parsed principal
hash never authenticates anyone. The actual preapply grant must supply the exact
operator, operation/challenge identity and normalized request before durable job
registration and arming; the [caller rule](guardian-caller-authority-decision.md)
is authorized source integration. Storage cannot create that grant or substitute Core's
Unix UID for it. Until a real producer exists the positive installed path refuses.

Actual repeated private request lookup is scoped to principal+validated private
idempotency-key digest, with the retained operation/plan/job/request/commit IDs.
Exact normalized request/context/candidate returns the SAME retained job; changed
request conflicts, and unknown registration returns unknown instead of new work.
This is not a claim that the unimplemented public HTTP apply/confirm idempotency
API works. HTTP request/response/authentication integration still needs its real producer;
no fabricated public key or empty confirmation-key placeholder is used.

The actual consumed postactivation LAN owner supplies confirmation DATA only after
its own accepted connection/TLS child checks. A confirmation256 record contains
`ARXCG02\n` at0, enrollment digest32 at8, boot epoch32 at40, armed sequence8 at72,
job32 at80, principal32 at112, actual accepted challenge nonce32 at144, digest32 of
the exact528-byte bootstrap at176, digest32 of the actual41-byte final result at208,
and16 reserved zero bytes. It is derived from that same consumed owner, not a
caller-supplied accepted Boolean, receipt or public confirm key. Only the
currently valid reissued challenge may supply it; old challenges stay revoked.
Its protected placement does not itself authorize confirmation or prove TLS.

The coordinated preapply profile is840 bytes with ARXPL02 magic and an explicit
expected-selector digest32 at528; all shifted downstream fields follow the
[caller freeze](guardian-caller-authority-decision.md). The final V2 profile uses
ARXVL02/ARXVA02/ARXVS02 with the EXISTING528/41 geometries; V1 bytes/parser/tests
stay unchanged. The embedded ARXAV01 carries immutable enrollment epoch/initial
commit. Actual C composition corroborates all104 bytes against protected
enrollment, and the V2 leaf checks that enrollment context rather than equating
it to the outer current boot epoch. Actual store/plan version selects V2, never
a client flag. Confirmation256 hashes the actual versioned528 bootstrap/result.

## Publication and crash cuts

1. Acquire the actual qualified store and selected checkpoint, validate immutable
   enrollment plus all required references, and reserve complete next-job space.
   Resolve existing same-principal/request registration BEFORE creating anything.
2. From the actual opaque compiler attempt, bracket complete output copy/readback/
   sync with that SAME attempt's current check. Derive fixed pending records from
   actual current authority, caller binding and candidate. Create/seal the pending
   generation; all file closes/name checks and generation+parent directory syncs
   must be known. Retain every partial or uncertain owner; no overwrite/repair.
3. Write/readback/fsync fixed `current.pending`, close once and recheck the expected
   old selector and actual pending generation. Rename to `current.record`, sync
   the store directory and reread exact selector+generation. Only this is durable
   registration/arming intent. This occurs before hardware arm; partial staging
   does not become a registered job or a fresh attempt after uncertainty.
4. Root install composition corroborates the same current map, pins inputs/programs
   and completes known old-reader retirement BEFORE actual hardware arm. Candidate
   original load/reap/clear/map then permits a challenge; no timer is reconstructed
   from disk. Before admission only known old-work retirement permits previous
   loading. Timely explicit confirmation admission excludes competing rollback.
5. CF follows actual confirmation consume and strict timely watchdog admission;
   RF follows actual previous load/clear/map. Create a DISTINCT terminal generation
   with derived exact result and actual confirmation data where present. Its files
   and directories must be durable; prepare exact selector scratch. Only after
   terminal generation AND selector scratch are file-synced call FILE_SYNCED once.
6. Known selector rename permits NAMESPACE_PUBLISHED once; known store-directory
   sync permits DIRECTORY_SYNCED once. Exact selector/generation readback AND
   actual selected installed map permit INSTALLATION_VERIFIED once, then known
   watchdog disarm/readback. No blocked operation has an independent feeder.
7. Root retires actual LAN/child/unselected-map references and retains the SAME
   selected map object/ticket for the next job. No struct copy, serialized map,
   imported PID or reset singleton transfers authority. Its original boot/store
   owner remains; only known named publication advances its namespace expectation.

Before a selector publication the prior complete selector is the only eligible
prior authority; new partial files are never authority. Rename/directory-sync/
readback uncertainty stops feeding/new jobs, preserves all references and never
starts a competing rollback, even when new bytes appear present. A surviving
terminal selector selects exact CF candidate or RF previous through qualified
boot/storage semantics, never an active-rule guess. Missing, corrupt, mixed,
foreign, overflow or unresolved selected/reference data blocks forwarding/apply.
No reset extends120 seconds, and terminal bytes alone do not prove disarm/cleanup.

## Boot context and runtime retention

A qualified real boot owner first selects and installs protected confirmed intent,
then constructs a DISTINCT boot checkpoint with a fresh actual authority epoch,
same selected commit/policy/bundle and prior checkpoint link. The OUTER sequence
is EXACTLY the selected prior checkpoint sequence (initial V2 boot is0); boot
alone never increments it. Its historical inner sequence/bytes remain unchanged.
The next pending transition uses outer sequence+1 and terminal uses+2, with
checked overflow. Initial preapply therefore accepts actual current sequence0. The inner historical
record stays unchanged; V2 outer context is authoritative only under actual boot/
writer/reset proof. Enrollment and verifier retain their original identity. This
is not caller-supplied epoch rotation or proof from counters. Publish the boot
checkpoint/selector with the same known durability before admitting new plans.
An unresolved pending job never gains a fresh timer. Existing V1 records/ARXCI01/02
are never reinterpreted or automatically upgraded; fresh-only V2 commissioning
requires the actual original never-started target/compiler owner and a separately
versioned fixed commissioning entry. No current parsed-byte backfill is permitted.

Runtime retention runs only at a verified clean idle/stopped boundary, with no
armed/admitted job and each garbage candidate's original child/FD/ticket known
retired. The actual current map remains continuously owned/current and excluded
from garbage; idle retention does not close its live ticket.
Mark live dependencies by selector kind before choosing eligible objects:
P requires its own candidate plus the exact previous selected material for active
recovery; T requires its sealed pending provenance plus CF candidate OR RF previous
material, not every obsolete previous material named in that pending snapshot;
B requires its actual selected material and checkpoint provenance, not historical
predecessor material chains. Embedded previous identities are audit DATA. Every
unknown/unresolved job retains ALL its possibly referenced material. Do not
recursively pin every old pending.previous bundle forever merely because its
manifest is retained for24-hour result lookup. Retain at least24
known monotonic hours and all referenced/unknown/replay-protected records. Same-
boot terminal time is usable only with that actual boot epoch and monotonic owner.
After reboot conservatively observe retained terminal objects for a fresh24 known
hours before age eligibility; no filesystem mtime or wall-clock jump shortens it.
The bounded source implementation additionally retains current-epoch private
key/job metadata as replay-referenced until an already-qualified context change
makes it stale. It never creates an epoch to reclaim space. Referenced metadata
may therefore exhaust the profile and block new jobs; this preserves replay
protection within the existing reference rule, not a new no-expiry policy.
Unknown age, backwards/failed clock, unknown reference or cleanup outcome preserves
objects and may refuse new applies when the reserved budget cannot be met.
The source collector refuses before any removal if a pending job has missing or
multiple terminal branches. Each live/referenced/replay-protected pending object
also retains its unique terminal provenance, including an older selected material
after a later RF. This keeps it known resolved without recursively retaining
obsolete previous material. Cached material reuse requires the same actual
generation, verified policy revision and full-bundle digest, not size alone.

Delete only exact unreferenced terminal runtime objects and their exclusively
owned subordinate names, using fixed typed unlinkat/rmdir operations on retained
validated directory FDs; recheck exact identity and reference closure before each
removal and sync parent directories after known completion. No recursive arbitrary
path deletion, history sweep, active material removal or retry on uncertain close/
unlink. Partial reclamation has no authority effect, but uncertainty blocks further
mutation. After expiry old public job/epoch keys must fail explicitly, never become
a new apply; that public API behavior still requires its real integration. Runtime
retention cannot touch source fixtures, .tools receipts or any development evidence.

## Actual APIs, consumers and ownership partition

All V2 APIs are private compiled guardian operations under closed installed gates,
not public DTO constructors or native authority factories. Store open borrows the
actual permanent `arx_guardian_store_owner` continuously; no client FD/path input.
The concrete names below are reserved by this freeze; the implementation header
will use the `arx_guardian_` prefix on each `v2_` name. Opaque types and dedicated
operations are not runtime registration/provider hooks:

- `v2_store_open(actual_store_owner)`, `v2_selected(store)`, `v2_current(store)`
  and `v2_lookup(store, actual_private_request_binding, selected_out)`:
  actual fixed directory/name/metadata/read/once-close bodies and selector consumer;
  return selected DATA, never installed-map or caller authority.
  Root uses `v2_store_begin(actual_store_owner, &out)` to retain the same opaque
  partial owner after reservation even when opening fails. NULL before reservation
  and an unsafe reserved owner are distinct; neither is a cleanup proof.
  `v2_enrollment` rereads the actual protected512 bytes; `v2_store_same` checks
  ONLY the original opaque store/borrowed directory association, with no
  filesystem/current-map proof; actual current consumers separately revalidate.
- `v2_pending_prepare(store, actual_compiler_attempt, actual_apply_binding)`:
  uses agreed compiler attempt current/output/current, exact private principal/
  request DATA, full reservation, real generation/staging operations. It returns
  only its opaque same-owner durable preparation; no supplied candidate bytes.
- `v2_pending_publish(pending)` and `v2_material(pending, PREVIOUS/CANDIDATE)`:
  actual atomic selector operation and fixed read-only material owner. The private
  fixed loader may borrow its pinned input FD only within the same retained
  guardian lifetime; it cannot close/import/serialize that owner or export a FD
  to Core. No public raw PF, filename or generation selector is accepted.
- Dedicated `v2_confirm_prepare(pending, actual_consumed_lan_owner)` and
  `v2_recover_prepare(pending, actual_recovery_commit)` derive terminal bytes only
  in root's actual installed branch; no client outcome Boolean/record input.
  Separate file-sync, publish, directory-sync and verify operations expose the
  four actual boundaries above; they do not claim map verification/disarm.
  `v2_pending_selected` exposes the exact immutable1536-byte manifest (armed368
  at544) as DATA; `v2_pending_binding` returns the unchanged preauthenticated
  binding. `v2_terminal_finish` clears only the completed active-storage-job
  pointer after root's actual clean-mapped predicate. No child/map owner is reset.
- `v2_retire_eligible(actual_store, actual_install_owner)`:
  calls actual `arx_guardian_install_retention_current(owner, store)` before/after
  validation and each removal, then uses ACTUAL `arx_guardian_clock()` directly
  for age. No supplied clock receipt/Boolean/callback. Root predicate requires
  same original store/install owner, no active job, actual current selected map
  and known watchdog disarm; current/hardware/child proof is never made by bytes.
- `v2_material_retire(material, actual_install_owner)` requires root's concrete
  no-borrow predicate before its once-close. `v2_store_release(store, owner)` uses
  a DISTINCT actual all-children/maps/material-borrows-retired predicate, closes
  owned areas/materials once, and leaves the original root directory borrowed.
  Unknown scan/descriptor closes remain retained and block release/retry.

The shared apply-binding DATA preserves exact `principal`, `operation` (actual
preapply nonce), normalized `request`, `plan`, `job`, `request_id`, `commit`,
`key_digest`, `expected_selector_digest`, `action_digest` and `candidate_bundle`,
each32 bytes. Values come from the SAME actual preauthenticated retained plan;
no IDs/keys/context are generated or replaced after authentication. The store
requires exact current-selector digest and exact compiler candidate match before
any preparation effect. The private supplied idempotency-key digest is retained;
this still does not claim the public HTTP apply/confirm API is implemented. The selected
DATA includes manifest/selector bytes, selected revision/full bundle/commit,
boot/enrollment identity and material reference; it exposes no PF or child owner.
The C partition is:

```c
struct arx_guardian_v2_store;
struct arx_guardian_v2_pending;
struct arx_guardian_v2_terminal;
struct arx_guardian_v2_material;
struct arx_guardian_v2_apply_binding {
    unsigned char principal[32], operation[32], request[32];
    unsigned char plan[32], job[32], request_id[32], commit[32];
    unsigned char key_digest[32], expected_selector_digest[32];
    unsigned char action_digest[32], candidate_bundle[32];
};
/* Names abbreviated above; actual header uses this full prefix. */
struct arx_guardian_v2_store *arx_guardian_v2_store_open(
    struct arx_guardian_store_owner *);
const struct arx_guardian_v2_pending *arx_guardian_v2_pending_prepare(
    struct arx_guardian_v2_store *,
    const struct arx_guardian_compiler_attempt *,
    const struct arx_guardian_v2_apply_binding *);
int arx_guardian_v2_pending_publish(const struct arx_guardian_v2_pending *);
int arx_guardian_v2_current(struct arx_guardian_v2_store *);
const struct arx_guardian_v2_terminal *arx_guardian_v2_confirm_prepare(
    const struct arx_guardian_v2_pending *, struct arx_guardian_lan_owner *);
const struct arx_guardian_v2_terminal *arx_guardian_v2_recover_prepare(
    const struct arx_guardian_v2_pending *, const unsigned char recovery_commit[32]);
int arx_guardian_v2_terminal_file_sync(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_publish(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_directory_sync(const struct arx_guardian_v2_terminal *);
int arx_guardian_v2_terminal_verify(const struct arx_guardian_v2_terminal *);
```

The exact typed selected/material/retention getters are frozen in
`native/guardian/store-v2.h` alongside this contract: actual store/job/material
owners only, no caller raw FD/PID, clock receipt or Boolean proof. Read-only input
FD is borrowed by the fixed private loader only and stays owned by its actual
material object; no separate close or serialized handoff. Root's install owner
must explicitly retain that material until its actual loader/map is retired.
Root's actual consumed-LAN DATA getter remains required before positive CF
preparation; the connected source path is described in the
[combined V2 source checkpoint](guardian-v2-plan-source.md). Intercepted storage
tests substitute that producer and do not qualify authentication or native effects.

**This storage worker:** new `native/guardian/store-v2.{c,h}` and
`store-v2-platform.{c,h}`, fully intercepted focused fixtures/literals, this
contract. Implement real readers/writers/native source, not a detached model.
No install/compiler/LAN/main/package edits or positive placeholder providers.

**Root:** owns install.{c,h}, current-map successor pointer and CF/RF composition,
actual old-reader/boot/watchdog/caller/LAN integration and final package closure.
It updates expected namespace only after exact known storage publication and actual
map checks. Root/assigned existing workers own opaque per-job compiler/LAN/native
scan contexts and their original child/once-close histories; no reset of legacy
singletons. Compiler shared retained job ceiling is4096, one active workspace.

The production reader/writer source now operates on the actual protected V2 store
and exact immutable generation files, with no V1 migration or constructor from
current bytes. It requires the original `initial.input` to match the full PF slice
of `initial.baseline`, as well as protected enrollment/verifier/format placement.
The existing fresh commissioner still writes V1 storage: actual fresh-target V2
format/enrollment/initial-input placement and qualified first boot context remain
explicit source/provider prerequisites. The reader does not backfill them or infer
freshness from absence. Root's actual plan→grant→pending→watchdog/terminal and
retained successor-map source are now connected under closed gates; see the
combined checkpoint for precise producer coverage and remaining startup gaps.

The focused storage fixture links the actual V2 store plus existing pure frame
and record parsers; every product filesystem/hash/clock/compiler/LAN/install
boundary is intercepted. Its public independent literals cover two actual source
jobs with CF→CF, CF→RF and RF→CF selection, durability/close/ambiguous-publication
failures, stale/conflicting bindings, replay/reference preservation and exact24h
old-context reclamation. Those in-memory effects establish no filesystem crash,
native SHA256, physical resource, current-map, hardware or deletion qualification.

Freeze independent repeated CF→CF, CF→RF and RF→CF literals, exact bound/overflow,
wrong principal/request, missing references, every durability cut, ambiguous
publication, age/reference/full-store/retirement failures and replay refusal
BEFORE production edits. Root/reviewer first review this contract, then review
exact implemented source/check hashes. Focused pure/intercepted checks only; native
reset/storage/PF/LAN/resource/capture/old-producer qualification, credential/security/
installation/CI effects and #63 remote writes remain held. Deferred PF#97 stays
separate. This source authorization does not grant actual deletion or maintenance.

References: [EDD](EDD.md#durable-state-machine),
[public change contract](../../contracts/change-plans-v1.md),
[ADR0026](../../adr/0026-policy-recovery-transaction.md),
[adopted ADR0029](../../adr/0029-guardian-watchdog-boot.md),
[existing first-job source](initial-pf-install-source.md) and [Test Design](TDD.md).
