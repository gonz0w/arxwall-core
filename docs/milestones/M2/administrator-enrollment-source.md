# First-install administrator verifier: source increment

## Connected source increment: protected boot readback

Focused closed/intercepted C checks and independent source review pass.
Native qualification remains outstanding.

Under #45/#47/#63, the enrolled boot composition reads the fixed
`administrator.verifier` through the existing retained protected-store owner,
after initial/pending intent selection and before store release. It returns the
existing104 bytes only after all required reads, name/descriptor checks and
known closes succeed. The legacy baseline-only preparation entry stays available;
the installed boot executable selects the enrolled variant and still refuses
before effects through its unchanged admission gate.

Frozen expectations for this increment, recorded before implementation:

- Missing qualification or invalid/reused owner clears both outputs and makes
  no OS call. The fixed enrolled entry requires a verifier output buffer.
- The fixed verifier must be same-device root:wheel0600, regular, one link and
  exactly104 bytes, with valid nanosecond metadata. Name/opened/final identity
  and protected-directory identity must remain equal; bounded read is exact.
- ARXAV01 and all three32-byte fields must be nonzero where required. Epoch must
  equal the selected protected intent; for a sequence-zero initial record the
  initial commit must also equal that record's self-root commit. Later pending
  selection retains the protected enrollment's original commit as credential
  data; it does not compare that root to the later current commit or invent a
  missing authenticated history.
- Any read/identity/close failure clears both results, spends the boot owner,
  attempts each known close once and retains each uncertain file/store number.
  No second preparation or descriptor-close retry is allowed.
- Existing baseline-only source behavior stays unchanged. Tests link actual
  store/selection/readback code with intercepted individual OS boundaries and
  existing public synthetic lineage; no file, credential, socket or process
  operation under test is real.

This readback is not a caller, challenge, current installed-map or old-producer
proof. Trusted current/original lineage and exclusive installed lifetime still
need their actual providers before runtime admission. No public protocol,
privileged role, persistent actor, installed grant or operational action is added.

## Original first-install placement increment

Status: implementation candidate in existing Core
[#63](https://github.com/gonz0w/arxwall-core/issues/63),
[#45](https://github.com/gonz0w/arxwall-core/issues/45) and
[#47](https://github.com/gonz0w/arxwall-core/issues/47). No installed admission,
actual enrollment, credential generation or native qualification.

The adopted boundary keeps the administrator secret with the operator and only
its verifier on the appliance. It is independent of the M1 machine credential:
`management.token`, its plaintext storage and Core/backend authority are unchanged
and must not be reused as guardian administrator authority. No human password,
OS-account helper, browser session or new privileged role is introduced.

## Bounded acceptance and implementation

This source increment connects one first-install verifier to the actual fixed
compiler baseline and initial durable placement. The source Definition of Ready
is the adopted narrow guardian/fixed compiler, independent administrator and
fresh-only commissioning design. Its Definition of Done is independently
reviewed source and focused public-literal/intercepted checks; actual installed
acceptance remains open on those stories.

`internal/adminverifier` accepts the existing 256-bit operator-held secret class:
exactly43 canonical unpadded URL-base64 characters decoding to32 bytes. It generates
no secret, reads no account/file, logs nothing and has no transport/session API.
It computes standard-library SHA256 over this exact concatenation:

```
arxwall-admin-secret-v1\n || epoch[32] || initial_commit[32] || raw_secret[32]
```

The domain ends in one LF, not two literal backslash/n characters. Epoch and
initial commit are explicit nonzero inputs supplied by the original owner;
neither hashing nor nonzero checks prove their uniqueness or current authority.
This high-entropy secret design is not a password KDF. The core neither generates
operator material nor promises to erase an immutable caller-supplied Go string.

The fixed104-byte `ARXAV01` record is:

| Offset | Bytes | Meaning |
|---|---|---|
|0|8|`ARXAV01` plus LF|
|8|32|Initial epoch|
|40|32|Initial commit|
|72|32|Domain-separated verifier; all-zero value refuses|

`Parse` requires exact size/magic and agreement with separately supplied expected
initial lineage. It copies the record and returns credential comparison only.
`Matches` strictly decodes and uses constant-time digest comparison. A parsed
record is not a caller, current-policy owner, fresh connection or guardian proof.
There is no enrollment replacement, reset, rotation or existing-image recovery
API. Restoring old enrollment bytes could restore the old credential; this source
does not detect rollback/cloning or authorize importing an existing image.

## Versioned fixed commissioning connection

`Baseline.InitialCommissionBytes` first validates enrollment binding, calls the
actual compiled baseline's existing `InitialBytes`, and returns `ARXCI02`. The
fixed no-argv C entry accepts this exact layout and EOF:

| Offset | Bytes | Meaning |
|---|---|---|
|0|8|`ARXCI02` plus LF|
|8|128|Nonzero epoch, commissioning event, request, initial commit,32 bytes each|
|136|32|Verifier only; never the operator secret|
|168|bounded|Existing complete `ARXCB01` compiler baseline|

The existing baseline caps and hashes are unchanged; total maximum is
168+3,473,432 =3,473,600 bytes. The parser reads in at most4096-byte chunks,
rejects unknown versions, truncation, zero identities/verifier and trailing input.
It derives `ARXAV01` and the sequence-zero `ARXCF01`, rather than accepting an
uploaded authority record or caller-selected path/FD/operation.

Frozen `ARXCI01` bytes and meaning remain unchanged:136-byte prefix followed by
the same baseline, without verifier bytes. It remains source-only baseline
preparation and does not enroll an administrator. Version1 is never reinterpreted
as version2; it refuses an existing `administrator.verifier`. Arxwall's own
installer profile must explicitly select version2 for the first-install path,
using the external installer's generic configuration. The r4
version1 handoff cannot silently claim the new administrator acceptance.

The original target/compiler admission gate still refuses before input,
allocation, hashing or paths. No original target/provider, compiler owner,
caller identity or trusted input can be manufactured from the wire format.

## Protected placement and uncertainty

The existing protected root:wheel0700 policy-state store and fixed descriptor
owner are reused. The transaction first requires actual absence of all five
fixed names; that is a collision check, never proof of freshness or retirement.
It exclusively places root:wheel0600 single-link same-filesystem regular files
in this order:

1. Exact compiled `initial.baseline`.
2. For version2 only, `administrator.verifier` bound to initial epoch/commit.
3. The self-root `authority.record`.

Every placement requires no-follow/exclusive create, exact write/size, complete
readback, stable descriptor metadata, file sync, one close attempt, matching
name metadata and directory sync before the next file can be created. Armed and
scratch absence is checked again before authority, and final baseline/verifier/
authority names and directory identity are rechecked before success. These
readbacks return no secret and confer no live confirmation capability.

Failure is terminal. Partial files remain, no overwrite/unlink/reset/retry exists,
and uncertain descriptor closes remain independently retained. A verifier failure
prevents new authority placement. `INITIAL_STORAGE_PREPARED` is still only source
storage preparation; all three production admission functions remain constant
refusals. Fixed package C closure already includes these bodies; no new installed
actor, account, listener, credential file generator or service is added.

## Proportional checks and remaining acceptance

Independent public fixtures use the explicit synthetic ascending bytes0..31, the
existing synthetic initial lineage and Python hashlib/base64; no RNG, real secret
or product encoder supplies the expected record/packet. Pure tests compare exact
bytes, strict/cross-lineage rejection, non-aliasing and credential separation.
The no-child C fixture intercepts every input, target, hash, metadata, write,
sync and close boundary; it checks both versions, full output/order, every callback
failure, collisions, malformed material and retained uncertainty. Existing static
checks remain required. These checks cannot qualify native SHA/filesystem/TLS.

Focused source results: the named pure verifier, enrolled-commission and existing
initial-material tests passed with retained Go1.27.3, offline dependencies and
two build workers. Both strict-C fixture variants passed with actual refusal or
test-only admission and all OS boundaries intercepted. The real commissioning
command linked on the host fallback and was never executed. `make check lint
secrets` and `git diff --check` passed. No broad/process-bearing/native campaign
or actual credential operation was used for this result.

Still required: the actual original never-started target and same-owned fixed
compiler handoff; protected runtime verifier loading and independently admitted
caller; TLS1.3 server identity plus new full postactivation TCP/TLS connection,
no resumption/0RTT or forwarded-header substitution; direct-LAN ingress and
job/challenge binding/replay control; installed-map/old-producer lineage; actual
OpenBSD8.0 package, storage/crash/boot/resources/hardware and end-to-end firewall
acceptance. The existing compiler/platform profile remains7.9, not relabeled8.0.

No actual credential enrollment, commissioning/image, root/security/PF/capture/
watchdog/reset, native service, host control, deployment or self-hosted CI effect
is authorized. PF#97 stays deferred and historical broader-Go descendant retirement
remains UNKNOWN. Issue acceptance and publication remain open/held.
