# Fresh initial storage transaction: connected source

Status: source candidate in Core #45/#47/#63; no operational commissioning,
fresh-target provider or installed/native qualification. No new public endpoint.

## Concrete composition

`policycompiler.Baseline.InitialBytes` consumes the actual immutable output of
`ReadBaseline`, which recompiles and compares the fixed policy/facts/PF/review.
The original offline target owner supplies four explicit nonzero per-instance
identities: epoch, commissioning event, request and initial commit. This method
generates no identity, credential or verifier and grants no authority. It returns
the existing `ARXCB01` baseline and an existing 368-byte `ARXCF01` confirmed record.

The record is sequence0 and self-root: previous/candidate revisions are the
policy's existing domain-separated SHA256, previous/candidate bundle identities
are SHA256 of the complete baseline frame, and previous/final commit identities
are the supplied initial commit. Compiler profile is the existing fixed
`openbsd-7.9-routed-static-publish-v1`. The event/request are commissioning
identities, not an armed runtime job. This adds no new serialized manifest or
caller-selected operation. Runtime8.0 support is not inferred from7.9 source.

The C `arx_guardian_commission_initial` path consumes these private held bytes
only after its original-target/compiler qualification boundary. It checks all
frame lengths, record structure/self-root/profile and actual policy/bundle hashes
before opening storage. Its digest adapter uses OpenBSD base
[SHA256Init/Update/Final](https://man.openbsd.org/SHA256Init.3); no custom crypto
or new dependency is introduced. Hash agreement corroborates bytes, not custody.
The qualified compiler child/input owner must still prove actual fixed compilation,
readback, successful wait and cleanup before handing these bytes to this path.

Reuse the fixed protected `/etc/arxwall/policy-state` opener. The original target
provider must establish that this namespace belongs to its exclusively owned,
fresh never-started target; no alternate root path/FD, chroot choice, namespace
emptiness or constructor flag is accepted as that proof. That provider is absent,
so `arx_guardian_commission_admission` is a constant refusal before hashes, paths
or writes. Existing guardian and boot gates remain unchanged constant refusals.

Once that joint boundary qualifies, the transaction does the following:

The later [verifier-only first-enrollment source](administrator-enrollment-source.md)
extends this exact body with a fifth fixed-name collision check and explicit
ARXCI02. Its verifier is read back and file+directory synced between baseline and
authority. The historical ARXCI01 path below remains baseline-only; it does not
enroll or authenticate an administrator. All gates below remain closed.

1. Require the four fixed names `armed.record`, `authority.record`,
   `authority.pending`, `initial.baseline` actually absent. This is a collision
   guard only. It cannot establish freshness or authorize an existing-image reset.
2. Exclusively create `initial.baseline`, root:wheel0600, no-follow/close-on-exec,
   single-link regular file on the same filesystem. Write the exact compiled
   frame once, require exact size, read back every byte in4096-byte chunks, sync
   the file, recheck metadata, close once, verify the fixed name and sync its
   directory. This precedes the first confirmed record write.
3. Recheck no armed/scratch record, then perform the same exclusive placement,
   readback, file sync, name check and directory sync for `authority.record`.
   No rename or overwrite of an existing authority is permitted.
4. Recheck armed/scratch absence, exact baseline/authority metadata and the
   protected directory identity. Close its owned store once. Return only
   `INITIAL_STORAGE_PREPARED`, never commissioning/forwarding/installed-PF success.

Every failure is terminal for that owner. Partial files remain in the fixed
namespace and prevent retry; no cleanup, unlink, rollback or repair operation
exists. Each known descriptor gets one close attempt; a failed close retains the
number and attempted state, and store-close uncertainty remains independent.
No fresh owner may reconstruct target ownership from these retained artifacts.

## Focused failure obligations

Retained binary literals are public synthetic data derived with Python struct/
hashlib from the existing independent publication vector `tcp-port-remap`, without
the product compiler/record builder. The pure Go test runs actual ReadBaseline
and compares the complete material to those literals. The C fixture reads those
retained bytes and intercepts every target, path, metadata, hash and durability
boundary. It links no native adapter and creates no fixture child or target file.

Required focused checks cover closed-entry zero callbacks; exact successful
bytes and baseline-before-authority durability; every callback failure; existing
names; wrong type/owner/mode/device/link/timestamp; low descriptors; short/corrupt
write/read; metadata/name substitution; simultaneous close uncertainty; missing
identities; malformed/cross-wired material; cap/trailing-length refusal; and no
owner replay. Host checks cannot qualify the native SHA256 or filesystem branch.

Current focused host results: `TestInitialIndependentCompilerMaterial` passed
using retained Go1.27.3 with offline dependencies and two build workers. Both
`-std=c11 -Wall -Wextra -Werror` C fixtures passed: the real refusal gate and the
test-only dormant commissioning gate with every target operation intercepted.
No broad Go, process-bearing, native or installed commissioning campaign ran;
the historical broader Go descendant-retirement state remains UNKNOWN.

## Remaining real owner and acceptance boundary

The subsequent [OpenBSD source package and fixed ABI](../../../packaging/openbsd/README.md)
provides a no-argv commissioning entry over explicit lineage and the existing
compiler baseline. It derives this record and calls this actual placement body;
it does not add a target issuer, compiler replacement or operational permission.

Bootweave's constrained product handoff is requirements-only. It does not expose
a production original-exclusive-target capability, qualified target namespace
selection or same-owned compiler launch/wait handoff. Those concrete interfaces
must carry original custody continuously through fixed placement/readback/
durability and once-only handoff; parsing a receipt, matching a hash or observing
an empty directory cannot substitute. The transaction body is implemented below
that closed boundary rather than issuing a synthetic successful target owner.

Actual initial policy installation/map and producer lineage, old-producer
retirement, hardware/reset/controller fence, native durability/crash behavior,
early boot/forwarding exclusion, direct-LAN administrator verifier, resources and
installer handoff remain mandatory and unproved. No PF/capture/watchdog/reset,
credential/security-setting, image/commissioning or deployment action is enabled.
PF #97 remains deferred; historical development evidence is never retired.
