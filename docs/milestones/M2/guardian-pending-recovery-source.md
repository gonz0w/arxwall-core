# Pending-job recovery store: connected source slice

Status: frozen implementation contract, 2026-10-22; no native qualification.
Tracks Core #45 and extends the [guardian watchdog boundary](guardian-watchdog-source.md).

The production C pending-job reader opens exactly `armed.record` and
`authority.record`, relative to a private directory descriptor supplied by the
qualified guardian/early-boot store opener. The subsequent
[fixed source opener](guardian-store-open-source.md) selects a read-only private
location; this reader accepts no client path/FD, arbitrary filename, socket or
storage service. Both
installed admission gates remain refusal-only. Missing journal is refused: idle
boot/enrollment and historical compaction are outside this finite pending-job path.

The caller must already establish the fixed store's safe ancestry, exclusive
writer lifetime, qualified reset/controller fence and filesystem/publication
semantics. The reader checks local descriptor/name/file metadata; those checks
do not manufacture the caller's missing proofs. Results are **recovery intent**,
never current-owner authority, confirmed success or forwarding permission. Actual
bundle bytes/profile, compiler provenance, native installation, state clearing
and early-boot override exclusion remain mandatory before forwarding.

## Frozen private representation and literal lineage

Each record is exactly 368 bytes. No native C-struct image, variable length,
padding, checksum-as-authority or timestamp is accepted. The format is a routine
private representation of existing M2 fields, not a new persistence architecture.

| Offset | Bytes | Field |
|---|---|---|
| 0 | 8 | Armed magic `ARXAR01\n` or authority magic `ARXCF01\n` |
| 8 | 32 | Authority epoch |
| 40 | 8 | Unsigned sequence, big endian |
| 48 | 32 | Job ID |
| 80 | 32 | Previous confirmed commit ID |
| 112 | 32 | Previous policy revision digest |
| 144 | 32 | Previous immutable bundle digest |
| 176 | 32 | Candidate policy revision digest |
| 208 | 32 | Candidate immutable bundle digest |
| 240 | 64 | Nonempty lowercase/digit/dot/hyphen compiler-profile identifier, NUL terminated with all remaining bytes zero |
| 304 | 32 | Normalized request/idempotency binding digest |
| 336 | 32 | Planned final commit ID (armed) or actual final commit ID (authority) |

All 32-byte fields must not be all-zero; individual zero bytes are permitted.
A journal reserves a final commit ID distinct
from its previous commit ID. Staging/reserving this ID does not publish authority.
Compiler-profile syntax does not qualify a native compiler profile.

Frozen literal reference: epoch `0x11` repeated, old authority sequence **41**,
armed sequence **42**, final candidate sequence **43**, current job `0x22`,
old job `0x33`, previous commit `0x44`, planned final commit `0x55`, previous
revision/bundle `0x66`/`0x77`, candidate revision/bundle `0x88`/`0x99`, request
binding `0xaa`, candidate profile `openbsd-7.9-routed-static-publication-v1`, old
profile `openbsd-7.9-routed-static-filter-v1` (both zero-padded).

| Observed authoritative head | Reader result |
|---|---|
| Same epoch, sequence 41, a different old job, final commit 0x44, candidate revision/bundle 0x66/0x77 | Previous recovery intent |
| Same epoch, sequence 43, current job, exact previous/candidate/profile/request fields, final commit 0x55 | Candidate recovery intent |
| Sequence 42/40/44, wrong epoch/job/commit/bundle/request/profile, missing or malformed record | Refuse; no guessed winner |

For general input, old head sequence equals armed sequence minus one and final
head sequence equals armed sequence plus one, without wrap. Armed sequence zero
or UINT64_MAX is refused. The previous and reserved final commit IDs must differ.
No maximum-sequence, matching-revision-only or desired-policy fallback exists.
The intent preserves the persisted epoch/sequence; only a later qualified owner
may reconstruct a fresh epoch. It grants no new lease or confirmation window.
Old intent takes the profile from the selected old authority record, not the
new journal. That record's prior historical job/previous-field/request bindings
must have valid representation but are not the current journal's bindings; its
job must differ from the new job. Current-job candidate resolution instead
matches every journal field except its magic and the declared sequence step.

## Frozen failure expectations before implementation

| ID | Failure or boundary | Required behavior |
|---|---|---|
| R01 | Installed guardian/boot qualification absent | Existing refusal stays; no store, watchdog, PF or forwarding calls |
| R02 | Non-new reader, invalid private FD/output, unresolved owned file | Refuse before OS calls; invalid inputs leave NEW untouched and repeating unchanged invalid inputs stays inert; no reset/retry after actual reading begins |
| R03 | Store is not root:wheel 0700 directory, or changes during read | Terminal refusal; no intent |
| R04 | Either fixed name missing, not a regular root:wheel 0600 file with exactly one link and 368 bytes | Refuse before opening that entry |
| R05 | Opened file differs from name metadata, content is short/error, file metadata changes or final name no longer matches | Terminal refusal; no intent |
| R06 | Any file-close failure | Retain unresolved file identity, terminal unsafe, no retry/replacement |
| R07 | Unknown magic/version, invalid profile/padding or any zero identity | Refuse; bytes do not become authority |
| R08 | Any lineage mismatch, sequence wrap or competing interpretation | Refuse; output cleared |
| R09 | Exact old or candidate literal lineage | Return only selected revision/bundle/profile/commit and persisted context, after all closes and directory checks succeed |
| R10 | Every injected OS boundary failure and every replay after failure/success | No partial/stale output, no repeated reads or implicit cleanup/disarm |

Files must be immutable published records in the qualified store. The reader
compares pre-name, open-FD, post-read and final-name identity/metadata, including
mtime/ctime seconds and nanoseconds and excluding atime changed by reading, but
this is not a substitute for exclusive ownership or a
reset/storage fence. It never creates, writes, renames, deletes or enumerates
historical records. Store descriptor ownership remains with the caller; an
uncertain child-file close remains explicitly retained in the reader.

## Check scope

Focused host C tests link the real protected reader and lineage parser to fake
individual metadata/open/pread/close boundaries. Records and metadata are literal
in-memory fixtures. No real store adapter, filesystem fixture, native operation,
socket, credential, process discovery or signal is executed. Actual OpenBSD
adapter code is source-only; host fallback syntax checking cannot qualify it.
Exact source hashes, a fresh retained build directory and compiler/test deadlines
require independent review before execution. This is not a model campaign or
permission to reuse any earlier source/native check receipt.
