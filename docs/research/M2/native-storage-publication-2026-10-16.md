# Native scratch storage publication research

Status: **Scoped native research passed; first unqualified attempt retained.**
Date: 2026-10-16 (America/Denver). Tracks Core #45.
See the [Test Design and limits](../../milestones/M2/native-storage-experiment.md).
This is not a guardian, journal format, runtime mutation boundary or durability
qualification. Full M1/M2 and both Core #45 acceptance criteria remain open.

## Qualified candidate and observations

Signed Core `78b5c8036863f5c2b5fc48120e31d76d63e5e769` passed the complete fresh
`make native-storage` execution on the pinned OpenBSD 7.9 AMD64 snapshot under
QEMU TCG on ARM64. The [sanitized machine receipt](native-storage-publication-2026-10-16.json)
binds nineteen selected source inputs and eleven native compiler/static-libc/
header/kernel/source/executable inputs. The subsequent evidence edit changes no
selected experiment source; the receipt stays bound to the executed candidate.

- All real/effective/saved UID/GID values were 65534 with empty supplementary
  groups before scratch access. The reported filesystem was FFS, block size 2048,
  mount flags 4120. These describe this guest, not a qualified appliance profile.
- Four distinct stopped/SIGKILL/reaped writer checkpoints passed, with exact fresh
  before/after bytes: old intent after partial pending write and file fsync before
  rename; candidate after rename and after directory fsync. Partial pending input
  was rejected; a complete pending candidate was not silently adopted.
- All ten fixed reader refusals and actual EBADF fsync, ENOENT rename and EACCES
  create controls passed with unchanged confirmed bytes. File and directory sync
  returned successfully on the exercised paths.
- Independently opened lock descriptors denied the same-inode competitor. A
  replacement inode admitted a competitor while the parent retained its old
  exclusive lock. Inherited lock descriptors were explicitly closed in children.
  The early-exit control and all other owned children were reaped.
- Both entry refusals, the independent base-utility final record read, exact
  remaining-entry check and scratch-directory removal passed.
- All five config/PF/forwarding/route/service preservation gates, private bootstrap
  key revocation, complete selected-source stability, owned VM teardown and base
  image verification passed. Route comparison ignores only Ref/Use activity
  columns; topology must match. All inherited snapshot operations/budgets remain.

Host foundation gates passed with 115 Python tests, link/config/action checks and
secret scanning. Go formatting/vet, CGo/pure-Go tests and OpenBSD cross-builds
passed; those are portable checks, not native product qualification. The strict
host checker rejects incomplete/reordered/forged observations and missing source,
isolation, preservation or cleanup gates. The new diagnostic regression preserves
the exact failing step without skipping the rest of the snapshot contract.

## Remaining qualification

This demonstrates process-interruption and namespace visibility only. The guest
kernel/cache kept running; it proves no reboot, power-loss, hardware/storage
durability, native write boundary, trusted path verifier, guardian or commit/expiry
arbiter. Failed-operation controls do not substitute for real ENOSPC/EIO/stalled
fsync/late I/O or native policy recovery. Advisory-lock replacement is an unsafe
control, not a selected serialization mechanism. M1/M2 acceptance stays open.

## Retained first attempt

Signed Core `f664ddd7de74894423c61ac82fba0cf7c96d06a0` executed the fixed native
fixture. Its private probe output passed the strict checker for four owned
stopped/SIGKILL/reaped writer checkpoints, ten reader refusals, failed-operation
preservation, stable/replaced-inode lock controls and the early-exit cleanup
control. Final base-utility record comparison and scratch removal completed.

The complete run nevertheless failed during `snapshot-after`, before the runner
could publish its final report. The recorded failure was `ValueError` in an SSH
operation with no exit result. The old runner did not identify the exact snapshot
field or retain the exception message, so the precise substep/cause is unknown.
Native input hashes and full final preservation results were not retained in a
completed receipt. None of this partial output qualifies the experiment.

The runner's finally path removed its VM. An independent host check after the
failure found zero QEMU processes for this exact owned image and zero owned
temporary VM directories; the pinned base-image SHA-256 matched. Private failure
and probe records remain in ignored local files.

The diagnostic follow-up records each preservation step before dispatch and after
completion, preserving every inherited snapshot and its 60-second command budget.
It adds a regression for a failure midway through the snapshot sequence. No
storage fixture fault is retried within a run; a new candidate must execute the
whole experiment and all final gates in a fresh disposable VM.
