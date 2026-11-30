# L-R01/1: metadata reader Test Design

Status: **Required future tests; none is reported run by this design packet.**
Date: 2026-10-20. Refs Core #46. Read [PRD](PRD.md), [EDD](EDD.md) and
[ADR 0030](../../../../adr/0030-pflog-metadata-reader-boundary.md).
Independent document review and portable repository checks validate this proposal
only. They cannot qualify a reader, BPF privacy, current authority or native bounds.

## Independent source and protocol vectors before implementation

| Scenario | Required independent oracle | Requirements |
|---|---|---|
| Empty/one/32 selectors, both families, first/last rule indices, full 32-byte IDs | Literal AXLG/AXLM bytes, offsets, length prefixes versus mandatory-NUL strings, unused-byte padding and sizes; no-selection performs no device operation | LR-01,04,06 |
| Unknown version/profile/flags; short/long/trailing frame; duplicate/overflow indices; bad IDs/labels; adjacent-deny mismatch | Whole grant/result refused, no accepted partial events or fallback | LR-01,04 |
| Exact filter bytecode for 1 and 32 selectors | Independently calculated forward jumps, instruction count at most 96; only allowed ordinals return 44 | LR-03 |
| Wrong length/action/reason/PF direction/AF/main anchor/subrule/index | Reject in kernel filter; interface/family catalog mismatch refuses complete reader epoch | LR-03,04 |
| Native mixed endian/header alignment | Independent native structs and byte vectors; exact qualified hdrlen/caplen/datalen and checked next-record offsets | LR-03,04 |
| Truncated header/capture/padding; arithmetic overflow; malformed second or last record | No partial accepted batch, even if earlier records were valid | LR-04 |
| 128 versus 129 retained; 1024 versus excess parsed; fourth successful/eighth attempted read; sixteenth poll; 65536 versus excess bytes | Complete-read validation, exact known omissions, explicit caps/gaps or whole-epoch refusal; no cap silently widened | LR-04,06,08 |
| Idle, EINTR/EAGAIN/zero reads, backward clock, one-second capture and three-second total deadline | Attempts charged; no busy spin, absent traffic claim, deadline extension or wrapped elapsed value | LR-06,08 |
| Partial/EOF/interrupted grant reads; partial/zero/interrupted result writes; all phase poll caps | Eight grant reads/eight grant polls, eight result writes/eight result polls, global32 polls; complete bounded frame or unavailable, no hidden retry loops | LR-04,06,08 |
| Delayed child entry, stalled capture past one second, deadline crossing despite small child elapsed | Parent spawn clock overrides child-entry metadata; no hard one-second fault-close claim; terminal cleanup required before successor/pre-arm apply | LR-02,06,09 |
| Counter wrap/reset, zero drop snapshot, known omissions and unread source | Overflow lower bound with unknown wrap distinct from omissions/gaps; no exact/lifetime loss or denial total | LR-07,08 |
| Valid result then missing EOF/nonzero exit/stale authority/unreaped child; slow/broken output | Unavailable/cleanup-pending overrides frame; no successor until independently terminal | LR-01,02,04,09 |

Future vectors must be written and independently reviewed before reader code;
this design adds no inert parser or helper. Source extraction preserves licenses
and exact retained archive/file hashes. Cross-builds remain separate from native
qualification.

## Producer exclusion: required adversarial proof

Trace every admitted PFLOG producer and its completion/locking boundary. Confirm
the narrow synchronous fresh PF_MATCH chain independently, then cover historical
ALL-state match rules, forced logs, LOG_MATCHES, post-PF_UNLOCK paths, in-flight
state deletion/import, initial ownership, restart and external writer exclusion.
Schedule an old producer across replacement, old reader stop, new FD open and
first new read. Reuse ordinals with different intent IDs and A-to-B-to-A equal
artifacts. Neither checksum/ticket equality nor a reaped old userspace reader
passes this test. State clearing is not itself proof of completed producers.

Until all accepted lineage and native schedules are proved, the expected result
is attribution unavailable. Do not test a caller `producer_verified` flag or add
one to make the test pass. No logging-triggered state flush, sleep-based fence,
kernel patch or deferred Core #97 research is selected by this packet.

## Native privacy and authority campaign, unrun

On a separately authorized disposable 7.9 AMD64 fixture, establish exact
sizeof/offsetof/alignment, BPF version and DLT, full header 100, UID offset 44,
direction offset 60 and framing spacing 28. Put unique synthetic sentinel bytes
in UID/PID/rewritten tuple/payload and BPF framing; prove filter delivery exposes
only 44 PFLOG bytes plus unavoidable native framing and sanitized output contains
none of those private fields. Test direction at 60 while returning 44; never
derive original direction from BPF OUT flags. Prove restrictive filter installed
before interface attachment, including startup interruption at each step.

Test wrong caller/executable/namespace/device/jail/account, mutable/replaced map,
foreign sink/listener/writer and extra descriptor refusal. Verify effective
16-KiB buffer refuses clamping; O_RDONLY denies injection; reject-all write filter
is present; BIOCLOCK blocks configuration but does not itself deny I/O; final
pledge permits stats and denies setup. Verify permanent groups/GID/UID drop,
empty unveil/jail, no PF/socket/grant FD, exec/fork/network/file creation denial
and no fallback repair. A setup failure produces no accepted sample.

## Native ownership, availability and pressure campaign, unrun

Exercise parent/Core/reader death, root-owner restart, stale grant/sequence, PID
reuse, slow/absent consumer, output pipe backpressure, source removal, idle/full
buffers, load/overflow, read interruptions, deadline/kill/reap failure and attempts
to start a second reader. Record exact process/group/FD/epoch identities and
terminal receipts. Only the owned child/group may be stopped; uncertain cleanup
prevents replacement and refuses a new apply before arming. No already-armed
watchdog/recovery operation may wait on collection. Show no reader during the
entire armed interval, including boot/recovery uncertainty.

Measure kernel buffer storage/overhead, FD count, application allocation, process
RSS, CPU, wall time and native packet/log-generation work separately. Fixed
buffers, rlimits, four reads and sampler thresholds are not measured bounds or
an offered-load CPU cap. Report sampling windows, omissions, overflow residues,
unknown wraps and unavailable intervals honestly. Demonstrate logging cannot
change policy, enable traffic, trigger state clearing or repair device/interface
settings. Require complete current evidence before any runtime capability claim.

## Review and release exit

The maintainer adopted the fixed guardian/confirmed-only/pre-arm semantics on
2026-10-21 (ADR0030). G-AUTHORITY/G-PREARM realization and qualification remain
incomplete, and G-PRODUCER remains unresolved. Runtime code additionally needs the
actual Core #45 trusted guardian/installed-map integration, independent vectors,
all applicable native gates and separately reviewed public journal/management
contracts. No current mock, source citation, portable check, old native receipt
or merged source preview satisfies these exits. Core #46 stays open; stock PF
and deferred Core #97 stay unchanged.
