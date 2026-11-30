# Fresh baseline boot selection: source connection

Status: source candidate in the existing Core #45/#47/#63 batch. No native or
installed qualification; both installed admission functions remain closed.

The maintainer adopted fresh-only offline commissioning and an explicit initial
policy baseline on 2026-10-23. The existing pending-job reader requires both an
armed record and a confirmed record. A fresh installation has no interrupted
job, so it cannot use that reader to select its first confirmed baseline.

## Initial lineage and selection

Use the existing 368-byte `ARXCF01` record, without introducing an enrollment
receipt or another serialized manifest. The initial sequence is zero. Its
previous and candidate policy revision/bundle are equal, and its previous and
final commit identities are equal: the first baseline is its own lineage root.
All existing nonzero identity and compiler-profile checks still apply. The
record's job/request fields retain the commissioning event's nonzero identities;
they do not describe an armed runtime job.

After the existing qualified fixed store opener, boot observes the one fixed
`armed.record` name. Only an actual `ENOENT` selects the initial-reader branch.
Any existing object selects the existing pending-job reader, whose errors never
fall back to initial selection. Every other observation failure refuses.

The initial branch validates the protected directory, reads the actual confirmed
record through the existing descriptor/name/readback reader, checks the initial
lineage, observes `armed.record` still missing and rechecks the complete directory
metadata. It selects `INITIAL` intent with persisted sequence zero and no journal
job. It never writes files, creates identity, deletes a journal, changes PF,
enables forwarding, disarms a watchdog or grants a new confirmation window.

Missing `armed.record` is a namespace observation, **not** proof of fresh-image
custody, absence of an older writer or permission to reset an existing appliance.
A copied/restored initial record cannot create enrollment authority. The original
offline fresh-target owner must separately bind the trusted compiler inputs and
exact compiled baseline, durable placement/readback, per-instance identity and
installed-map/producer lineage through handoff. No production provider of those
joint proofs exists in this slice. The boot entry still returns refusal before
any path operation because its installed gate has no positive issuer.

The [initial storage transaction](fresh-baseline-writer-source.md) now prepares
these exact record/baseline bytes and implements their exclusive durable placement
below a separately closed original-target/compiler-owner boundary. It does not
make serialized initial intent a commissioning capability.

## Frozen focused expectations

| Case | Required behavior |
|---|---|
| I01 | Closed installed gate: zero path/store callbacks, no changed owner or output intent |
| I02 | Valid literal sequence0/self-root baseline and absent armed name: initial intent, no journal job, all known descriptors closed once |
| I03 | Existing armed name: unchanged previous/candidate pending selection; malformed pending data never falls back |
| I04 | Observation error, missing/damaged authority, nonzero initial sequence or unequal root identities: refuse, zero output, terminal owner |
| I05 | Armed name appears during selection or directory/name/descriptor metadata changes: refuse; no inferred winner |
| I06 | Read/close failure: retain unresolved descriptor independently, close known store once, no blind close/reopen/replay |
| I07 | Any completed attempt: same owner cannot select again or obtain fresh authority |

The source fixture links the actual opener, boot preparation and record readers
and intercepts individual OS boundaries with literal records. No fake authority
issuer is added. Focused tests, native root-filesystem durability, original-target
handoff, reset/old-writer fencing, installed PF/producer agreement, actual early
boot ordering and resources remain separately required. The current source tests
passed in two focused host builds: the real closed admission gate and the existing
test-only admission translation unit. Both replace every OS boundary, and neither
links the native adapter or creates fixture children. These focused passes do not
resolve the unrelated broader Go run's descendant-retirement uncertainty; broad
process-bearing and native campaigns remain held.
