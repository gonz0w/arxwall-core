# Native scratch storage experiment

Status: **Research fixture; native execution requires a candidate receipt.**
Tracks [Core #45](https://github.com/gonz0w/arxwall-core/issues/45) and the
C-JOURNAL/STORAGE/FAULT/STATUS obligations in the [Test Design](TDD.md).
It follows the [ordering model](recovery-ordering-model.md), merged by the
maintainer in [Core PR #86](https://github.com/gonz0w/arxwall-core/pull/86).
This selects no guardian, journal format, durable arbiter or native write boundary.
The [candidate evidence](../../research/M2/native-storage-publication-2026-10-16.md)
records the scoped native pass and first unqualified attempt separately.

## Question and experiment

Observe actual OpenBSD 7.9 AMD64 FFS file/namespace operations in an unprivileged
scratch directory. `make native-storage` boots the existing pinned disposable
snapshot with no host mount or external egress. A fixed C fixture starts through
the VM research root channel, closes inherited descriptors above stderr and drops
all real/effective/saved user/group identities to 65534 with no supplementary
groups before opening scratch files. It accepts no operation or path arguments.
No account, helper, daemon, listener or service is installed as a product.

The fixture uses only two exact synthetic byte records (`old` and `candidate`).
They are not a proposed journal schema, PF artifact or policy identity contract.
The native compiler, static libc, kernel and selected headers/binaries are hashed.
Filesystem type, block size and mount flags are recorded without mount paths.

| Native scenario | Required observation |
|---|---|
| Partial pending write, then owned SIGKILL | Confirmed path still reads exact old bytes; partial pending record is refused |
| File fsync before rename, then owned SIGKILL | Confirmed path still reads old bytes; a complete candidate pending file is not implicitly adopted |
| Rename before directory fsync, then owned SIGKILL | Confirmed path reads complete candidate bytes in the running VM; no crash-durability inference |
| Directory fsync before acknowledgement, then owned SIGKILL | Complete candidate bytes remain readable; lost acknowledgement does not imply unchanged namespace |
| Ten reader refusals | Missing, partial, corrupt magic, oversized, wrong mode, hard-linked, symlink, FIFO, directory and root-owned unreadable file produce no accepted record |
| Failed operations | Actual EBADF fsync, ENOENT rename and EACCES create preserve exact confirmed bytes |
| Stable lock inode | Independently opened child descriptor cannot acquire the parent's exclusive advisory lock |
| Replaced lock inode | New inode can be exclusively locked while the parent still holds the old inode; a lock pathname alone is not a persistent authority fence |

Every interruption requires an actual stopped direct child, exact SIGKILL status,
reaping and an ECHILD check. Fresh path reads before/after killing must agree.
An early-exit child control verifies terminal reaping clears owned-PID bookkeeping;
a reaped PID is never left eligible for cleanup signaling.
The lock children close their inherited lock descriptor before independently
opening the path. A base `cat` independently checks final candidate bytes; exact
scratch entries and directory removal are mandatory. No fixture fault is retried.

The strict host checker rejects missing/reordered checkpoints, wrong bytes,
booleans substituted for counts, duplicate/unknown JSON keys, malformed/oversized
frames and incomplete source/isolation/preservation/cleanup gates. Host tests use
explicitly synthetic vectors, not native evidence. Qualification requires a clean
signed candidate, unchanged complete selected sources, private bootstrap-key
revocation, native config/PF/forwarding/route/service preservation, owned VM
teardown and an unchanged base image. Raw diagnostics remain ignored/private.

## Sources and limits

Native calls follow release-specific [open/openat](https://man.openbsd.org/OpenBSD-7.9/open.2),
[fsync](https://man.openbsd.org/OpenBSD-7.9/fsync.2),
[rename/renameat](https://man.openbsd.org/OpenBSD-7.9/rename.2) and
[flock](https://man.openbsd.org/OpenBSD-7.9/flock.2) contracts.
Non-following final-component opens and metadata/content checks do not prove
generic safe ancestry or protection against an out-of-band writer. Advisory locks
coordinate cooperating descriptors; the replacement control deliberately shows
the limits of treating a pathname as that identity.

Process SIGKILL leaves the guest kernel and its cache running. It is not an OS
crash, reboot, device reset, power cut or filesystem durability qualification.
Directory fsync returning successfully is an observation, not a physical storage
claim. This does not inject real short writes, ENOSPC, EIO, a read-only filesystem,
stalled fsync or late kernel I/O; a partial record and EBADF are distinct cases.
No concurrent reader flood, deadline, fairness, network/PF/state operation,
guardian confinement, verifier, boot ordering or commit/expiry fence is tested.
The ordering model's arbiter assumption remains unresolved. Both Core #45 criteria
and M1/M2 acceptance remain open; the live lab is excluded.
