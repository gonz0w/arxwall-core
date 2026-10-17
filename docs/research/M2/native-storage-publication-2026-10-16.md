# Native scratch storage publication research

Status: **First attempt unqualified; fresh diagnostic candidate not yet executed.**
Date: 2026-10-16 (America/Denver). Tracks Core #45.
See the [Test Design and limits](../../milestones/M2/native-storage-experiment.md).
This is not a guardian, journal format, runtime mutation boundary or durability
qualification. Full M1/M2 and both Core #45 acceptance criteria remain open.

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
