# Admitted authority settlement: connected source slice

Status: source implementation in progress; installed qualification absent.
This connects the existing watchdog COMMITTING owner, fixed protected store and
pending-job reader to synchronous authority publication. It neither admits a
caller nor establishes physical PF agreement or confirmed-success authority.

## One private source path

Only a qualified installed guardian may call this path after actual caller,
fresh-path and explicit confirmation verification, within the existing admission
window. The installed wrapper checks the unchanged refusal-only gate before any
store, clock or watchdog operation. No client candidate, path, descriptor,
receipt, boolean authority assertion or external publisher is accepted.

The one admitted owner must be COMMITTING with progress0. Acquire the fixed store,
read the actual protected armed and current authority records, and require exact
PREVIOUS lineage. Derive the candidate authority bytes from the protected armed
record alone: replace magic with ARXCF01/newline and encode armed sequence+1 in
big endian, preserving every other byte including reserved final commit identity.
Already-candidate authority, unknown lineage and overflow refuse; no replay writer.

Create only `authority.pending` in that same directory, read/write exclusive-create
0600, no-follow/close-on-exec/nonblocking. Existing scratch refuses without change.
Validate its root:wheel regular single-link size0 metadata and same device.
Write368 bytes once; require exact size368 afterward, allowing only this write
to change size/timestamps before stable metadata/readback/file-sync checks.
Read back exact bytes and check stable metadata around file sync.
After known successful file sync, call the real FILE_SYNCED progress hook once.
Close scratch once; check its current name still identifies those exact bytes'
inode/metadata. Re-read armed and authority records and require the same exact
bytes before namespace publication. This supplements, but cannot replace, the
qualified sole writer/exclusive lifetime and filesystem/reset fence.

Rename that fixed scratch name over the fixed old `authority.record`, then call
NAMESPACE_PUBLISHED only on known completion. Sync the owned directory, then call
DIRECTORY_SYNCED only on known completion. Finally read the protected authority
again, require exact candidate bytes, and recheck directory identity/owner/mode
(excluding size/times changed by this path's own namespace work). Close the store
once. Keep `armed.record` and historical evidence. No cleanup/unlink, rollback,
replacement, watchdog disarm, admission renewal or fourth progress hook exists.

On every error after an attempt starts, mark the admitted watchdog unsafe before
any potentially blocking cleanup close. Retain reader-file, scratch-file and
store uncertainties independently; never reinitialize a helper owner to retry.

A completed source operation means STORAGE_SETTLED, with the watchdog still
COMMITTING at progress3. It does not establish native durability qualification,
installed-policy/current-owner agreement, fresh-path proof or final confirmation.
Those are mandatory before a success reply or release of actual mutation authority.

## Frozen failure expectations

| Case | Required result |
|---|---|
| C01 | Installed qualification absent | Refuse before all OS/clock/watchdog calls, no owner mutation |
| C02 | Invalid/reused owner, watchdog not COMMITTING/progress0 | Refuse with zero callbacks; never mint admission |
| C03 | Store acquisition/read failure, candidate/foreign/stale lineage | No create/publish; retain uncertainties; admitted owner becomes unsafe |
| C04 | Existing scratch, low descriptor0/1/2, unsafe metadata or wrong device | Refuse, no overwrite or publication, one owned close attempt |
| C05 | Write failure/short write, changed readback or file-sync failure/drift | No progress/publication; retain scratch and stop feed |
| C06 | Completed file sync | Only first real progress hook; hardware/clock/readback error prevents publication |
| C07 | Scratch-close/name change or armed/old-head byte substitution | No publish, terminal unsafe, no close retry |
| C08 | Rename failure/unknown | No namespace-progress hook or competing rollback; possible candidate outcome remains unknown |
| C09 | Directory-sync failure/unknown or progress error | No success, stop feed, retain armed history; never undo possibly published authority |
| C10 | Final authority/directory mismatch or any close failure | Unsafe, no confirmation; retain every unresolved file/store descriptor |
| C11 | Known three-stage completion after timely admission | Candidate literal sequence43/identity, STORAGE_SETTLED/progress3 even after120s; no fourth hook/confirm/disarm |
| C12 | Repeated call after any actual attempt | No callbacks or scratch cleanup; state cannot be reused |

Synthetic expectations reuse the independently frozen old41/armed42/candidate43
record literals, with candidate expected bytes assembled independently of the
product conversion. Fake OS boundaries must intercept every read/write/sync/rename,
clock and watchdog operation while linking the actual reader/opener/watchdog.
Exercise every operation failure, short/readback/drift cases, post120s progress,
old-record substitution, multiple close failures and refusal-only installed entry.
A separate test-only admission translation unit may reach the dormant composition;
it must never link installed entries or a real OS adapter. No native fixtures run.

Actual exclusive owner/caller admission, journal arming/enrollment, qualified
hardware/storage/reset/controller fencing, protected bundle/PF verification,
cleanup/resources and recovery-first boot remain unproved. Installed paths stay
closed; no native write, watchdog, reset, PF, forwarding or security change is
authorized by source implementation or fake success.
