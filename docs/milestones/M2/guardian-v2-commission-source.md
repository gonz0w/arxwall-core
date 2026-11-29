# Fresh V2 commissioning source contract

Ready source slice within [#45](https://github.com/gonz0w/arxwall-core/issues/45),
[#47](https://github.com/gonz0w/arxwall-core/issues/47) and existing fresh-install
[#63](https://github.com/gonz0w/arxwall-core/issues/63). This connects the adopted
fresh-only commissioning direction to the already frozen V2 reader. It does not
establish target freshness, compiler custody, old-producer retirement or native
acceptance. Installed/commissioning/boot gates remain constant refusals.

## Fixed input and owner

The existing no-argument commissioning executable gains an explicit ARXCI03
branch. ARXCI01/02 retain their exact layouts and V1 placement semantics. There
is no format guessing, migration, existing-image adoption, client path, FD, mode,
operation or requested epoch rotation. The fixed input is exactly:

| Offset | Bytes | Meaning |
|---|---|---|
|0|8|`ARXCI03` plus LF|
|8|32|Explicit nonzero instance identity|
|40|128|Existing nonzero epoch, commissioning event, request and initial commit|
|168|32|Existing verifier bytes only, never the operator secret|
|200|bounded|One complete ARXCB01 compiler frame, followed by EOF|

The same original offline target/compiler job supplies these identities and the
actual compiled frame. Nonzero values and a valid frame are DATA; they cannot
prove uniqueness, freshness, exclusive target ownership or original child exit.
The C entry derives the same ARXCF01 self-root and ARXAV01 verifier binding as V2
input formerly did; only the explicit03 branch requests V2 storage. The Go export
requires an actual checked Baseline plus separately bound enrollment and returns
detached bytes. It creates no identity or credential and performs no OS effects.

The installed main retains both its original legacy owner and concrete V2 owner
for the entire dispatch. The old legacy-only C entry remains available and
rejects03. Admission and fresh owner checks precede stdin, allocation, hashing or
paths. Input refusal spends only its selected source owner; a successful storage
result never means commissioning handoff, installed PF or forwarding admission.

## Placement and failure boundary

Use the original protected `/etc/arxwall/policy-state` directory owner and only
fixed typed names from the [V2 contract](guardian-rollover-decision.md). Require
empty destination namespace before creation, without treating emptiness as
fresh-target proof. Never overwrite, resume, adopt a matching partial object or
remove partial state. Validate the self-root, full frame/policy digests, verifier
and explicit instance before placement. Preserve existing caps and7.9 profile.
Before creating any policy records, check the actual store mount for writable,
non-asynchronous metadata I/O. The stock OpenBSD installer mounts its target
with asynchronous metadata I/O. The original installer must clear that mount
option while it still owns the target, then verify the same mount before setup.

Place exact initial.baseline, initial.input (the full PF slice), bound verifier,
enrollment512 and format8, with exact protected metadata, readback, file sync and
directory durability. Create and validate fixed protected generations and
confirmations directories. Construct the existing initial ARXBG02 manifest1536,
its SHA256-derived generation name, and exact selector160 from those same bytes.
Reuse the frozen geometry, with new independent literals for the explicit03
instance and initial self-root epoch; existing reader fixtures stay unchanged. Complete
generation and parent durability before publishing current.record last. No
mutable armed or runtime job is created. Verify final bytes/identity before
known once-close release. The actual V2 reader must accept these output bytes;
that is storage compatibility, not boot/producer qualification.

Every partial creation/write/sync/readback/close failure makes the original
owner unsafe. Retain actual acquired descriptors and once-close history on
uncertainty, including low descriptor values. No second invocation, rollback,
cleanup, descriptor-number adoption or current-record success inference follows.
The parent offline builder must refuse image startup/export/handoff after any
failure or unknown ownership outcome. Development evidence is never a cleanup
target.

The fixed fresh-profile boot executable calls the existing initial V2
B/sequence0 constructor, still behind both constant refusal gates. It does not
guess a format or fall back to the legacy reader. Legacy01/02 placement and
private readers stay available unchanged; they are not automatically adopted
into this V2 profile. Runtime T/P restart/recovery needs its own existing-contract
source composition before that path can be admitted.

## Frozen acceptance and test scope

Before production implementation, independently freeze the200-byte prefix and
full public fixture hash. Check exact03 export against it, detached storage,
missing instance/lineage, wrong enrollment, unavailable compiler and unchanged02.
The actual C dispatch must cover fragmented input, every truncation boundary,
overflow/extra bytes, invalid IDs/header and zero subject calls behind the real
gate. The actual writer must cover its expected files and V2-reader compatibility,
partial write/sync/identity/once-close failures, existing/partial destinations and
failure refusal without retry/overwrite. All product OS/compiler/target/hash
boundaries in portable C fixtures are intercepted; no native or credential work.

Required native gates remain: original never-started target/compiler ownership,
protected executable/account/TLS custody, filesystem crash/durability/resource
proof and qualified first boot/old-producer lineage. V2 pending/restart recovery,
boot authority checkpointing, actual kernel-facts semantics and Core/public API
composition remain later source slices under their existing contracts. No CI,
credentials, kernel/PF operation, installation or deployment is authorized here.
