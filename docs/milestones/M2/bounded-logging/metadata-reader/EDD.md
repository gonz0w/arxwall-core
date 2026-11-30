# L-R01/1: fixed reader engineering proposal

Status: **Guardian/confirmed-only/pre-arm semantics adopted 2026-10-21;
remaining realization proposed, no runtime implementation or native evidence.**
Date: 2026-10-20. Read [PRD](PRD.md), [Test Design](TDD.md),
[ADR 0030](../../../../adr/0030-pflog-metadata-reader-boundary.md) and
[L-D01/1](../EDD.md). This narrows the previously open reader mechanism without
claiming an existing guardian, capture permission or usable logging capability.

## Trust, authority and installed mapping

The future exclusive root guardian owns the confirmed installed-policy record,
actual native rule enumeration and reader lifetime. Its root-owned immutable
catalog is built from the exact installed L-P01/1 artifact and checked against
native enumeration: main ruleset only, exact profile, all native rules and
options, no unknown anchors/options/loggers, at most 32 samplers, immediately
adjacent paired denies, labels/predicates/indices matching the artifact. A ticket
protects enumeration freshness; it is not an event generation tag. The selected
PF status checksum is not the artifact hash and omits some logging fields.

Map transfer is a proposed private inherited pipe, created and prefilled by that
guardian for its fixed child, then closed by the parent. The child requires a
complete bounded grant and EOF before setup; its read end is nonblocking before
entry. No requests, ancillary FDs or Core
input are accepted. Exact pipe prefill capacity is a native gate. Neither a
digest nor possession of a frame authenticates arbitrary callers. Correct parent
identity, fixed executable and private descriptor lineage are part of the future
trusted spawn implementation under Core #45, not claims supplied in the frame.

The grant binds a boot cookie, authority epoch, strictly increasing authority
sequence, fresh reader epoch, installed artifact SHA-256 and policy revision
SHA-256. Sequence exhaustion/restart/ownership loss invalidates all outstanding
grants; no reuse or wrap. Cookies are continuity identifiers, not credentials.
The parent accepts one output only for its outstanding child/epoch/current
confirmed mapping. It drains bounded output independently of slow Core clients.
Core never receives BPF, PF or grant-pipe descriptors and never supplies a map.

### Confirmed-only transition interlock

1. Collection starts only after the future guardian independently establishes
   confirmed installed authority, exact mapping and all producer/sink gates.
2. Before arming any change, invalidate admission for the old reader, stop it,
   close/discard parent output and independently verify terminal child/group and
   descriptor ownership. A frame arriving after invalidation is discarded.
3. If cleanup is uncertain, refuse the new change before arming. No replacement
   reader starts while any old capture capability may survive. No reader is
   launched during activation, confirmation, recovery or uncertain boot state.
4. The already-armed watchdog and durable recovery arbiter never wait on a reader.
   A new epoch requires a newly confirmed native installation and fresh mapping.

These availability/boundary semantics were **adopted on 2026-10-21**, as recorded
in ADR0030; no guardian operation or installed authority is implemented. Logging
failure alone does not mutate traffic or clear
states. Existing proposed M2 apply/recovery state clearing is independently
disruptive and must be qualified separately; the reader cannot request it.

### Kernel producer barrier and ABA

Retained 7.9 source has a profile-specific argument for fresh plain PF_MATCH:
`pf_test_rule` asserts PF_LOCK (`pf.c:4901`); `pf_match_rule` calls `pflog_packet`
synchronously (`4774–4800`); `pflog_packet` calls BPF (`if_pflog.c:189–256`);
`bpf_mtap_hdr` filters and `bpf_catchpacket` copies before return
(`bpf.c:1359–1410,1550–1618`). PF_LOCK is a write rwlock
(`pfvar_priv.h:623–640`). Replacing rules holds that same lock
(`pf_ioctl.c:869–915,3679–3701`). An already-executing fresh sampler therefore
finishes this synchronous copy before the replacing swap acquires the lock.

This is not an all-PFLOG epoch API. `pf.c:8558–8559` releases PF_LOCK before
the late `8663–8676` logging paths. Retained ALL-state match rules can emit using
an old PF_MATCH rule pointer and an ordinal reused by the new policy. Current
L-P01/1 excludes ALL/MATCHES/user logging, but current intent alone does not prove
historical/foreign state lineage. No untagged event identifies its installation.

`G-PRODUCER` stays **unresolved** until complete source/native evidence covers all
accepted producers, initial/restart lineage, in-flight work and any state import
or foreign writer in scope. A new FD clears old capture buffers only. State clear
alone does not prove old in-flight producers finished. Before/after ticket or
checksum reads, A-to-B-to-A content equality, a grace delay and a caller
`producer_verified` flag are insufficient. Unknown lineage keeps attribution
unavailable. No new kernel fence, platform research or Core #97 work is selected.

## Fixed reader setup and confinement

Propose one static base-C `/usr/libexec/arxwall-log-reader`, invoked only by the
future root guardian, no setuid bit, caller argv, shell, network or runtime child.
Its trusted startup validates root-owned safe executable/device/jail ancestors,
fixed device kind/owner/mode, empty jail identity and the exact inherited FD set.
UID/GID 32763 with no supplementary groups is proposed, distinct from existing
Core/PF/ntpd identities; allocation and privilege behavior remain native gates.

1. Read at most 7,936 grant bytes plus EOF, validate the complete frame and close
   its input. Zero selectors produces only a no-selection response, no BPF open.
2. Open fixed `/dev/bpf` read-only, nonblocking, close-on-exec and no-follow. No
   PF descriptor is passed. Request and read back exactly 16,384 buffer bytes.
3. Install the fixed restrictive read filter **before BIOCSETIF**; a NULL filter
   otherwise accepts broadly. Install reject-all write filter as defense in
   depth. Configure immediate/nonblocking behavior. Verify default PASS fildrop;
   never request packet dropping, promiscuous mode or a caller capture length.
4. Attach only pre-existing exclusively owned `pflog0`; verify exact interface,
   DLT_PFLOG, BPF version, effective buffer and setup results. No create/up/repair
   fallback and no capture file. Exclusive ownership is a deployment assumption
   to establish, not a BPF per-descriptor lock property: BPF permits listeners.
5. BIOCLOCK before privilege drop. It prevents filter/interface/buffer changes,
   but does not itself deny reads/writes; O_RDONLY is essential. Close unrelated
   descriptors, chroot via the validated jail, chdir `/`, clear groups, permanently
   set/verify GID/UID, close namespace handles, lock empty unveil and pledge
   `stdio bpf`. All setup ioctls precede pledge: `bpf` permits BIOCGSTATS, not
   setup. No proc/exec/id/inet/unix/sendfd/recvfd promises remain.

Proposed final FD set is null stdin/stderr, private sanitized stdout and one
read-only BPF FD. No inherited writable file, PF FD, accepted socket or grant FD
survives. Proposed hard limits: NOFILE 8, DATA 8 MiB, STACK 1 MiB, CORE 0, CPU
one second. These and fixed application buffers at most 64 KiB need qualification;
they are not process RSS or wall-time measurements. Root startup remains trusted.

## Exact filter and native framing

The retained source-derived AMD64 layout is full `pfloghdr` 100 bytes; UID begins
at offset 44, original PF direction is offset 60. Filter predicates require:
native packet length at least 100; header length byte 100; PF_MATCH; PFRES_MATCH;
PF_IN at 60; AF_INET or AF_INET6; all 16 main-ruleset bytes at 20 zero; subrule at
40 equal `0xffffffff`; rule number at 36 equal one of the trusted at-most-32
indices. Return **44** on admission, zero otherwise. No ALL/MATCHES/user profile
is admitted. Reader additionally compares family and all interface bytes at 4
against the matched catalog entry and refuses the whole epoch on mismatch.

A fixed forward-only compare chain needs at most 58 instructions for 32 indices;
hard cap 96, no caller bytecode. Exact generated instructions and jump offsets
must have independent vectors before future code. The filter can inspect offset
60 without copying bytes 44 onward. Sanitized ingress direction means
filter-enforced/intent direction, not a delivered direction byte. BPF tap OUT
flags describe pflog delivery, not original packet direction. Native ABI/filter
delivery tests, not this arithmetic, establish privacy.

Native `bpf_hdr` is separate and host-endian; candidate size/header spacing is 28
bytes and word alignment four. Its timestamps, original length, interface/flow
metadata and flags are private transient input. Require qualified exact hdrlen
28, caplen 44 and datalen at least 100; checked `WORDALIGN(hdrlen+caplen)` must
fit remaining bytes. Validate every frame and consume each read exactly, with no
trailing fragments/padding guessed from another host. PF rule numbers within the
prefix are network-endian. Never copy a host struct into the private output.

The reader discards framing, native interface/ruleset names, indices and labels
after validation. It cannot prevent the kernel constructing the full header or
other authorized listeners seeing it. No raw header, packet length, wall time,
UID/PID, tuple, payload, tuple hash or diagnostic text reaches Core.

## Finite processing, output and cleanup

| Bound | Proposed value and behavior |
|---|---|
| Normal-work deadline | Parent records trusted spawn and begins stop at three seconds; child independently checks three seconds from entry before every operation. Only parent timing enforces the spawn deadline; child timing cannot extend it |
| Capture window | One second from attach during cooperative operation. Stalls may retain the FD until actual independent parent cleanup; this is not a hard fault-time close bound |
| Starts | At least five seconds apart; one actual owned reader; gaps explicit; no runtime scheduler added here |
| Native buffer | Exactly 16,384 bytes; two kernel buffers imply 32,768 logical bytes plus unmeasured kernel overhead; one 16-KiB userspace input buffer |
| Grant input | At most eight read attempts including EOF/EINTR/EAGAIN/zero and eight polls, at most 7,936 frame bytes plus one excess-byte/EOF check; incomplete/unterminated/excess input refuses |
| Capture I/O | At most four successful reads, eight read attempts including EINTR/EAGAIN/zero, sixteen polls |
| Result output | At most eight nonblocking write attempts including partial/EINTR/EAGAIN/zero and eight polls; incomplete frame refuses |
| All phases | At most 32 total poll attempts including interrupted polls; each at most 100 ms and remaining child deadline. Fixed setup and final stats calls get one attempt each, no hidden retry loops |
| Parsing | At most 65,536 returned bytes and 1,024 complete records; checked arithmetic; validate all read data even after output fills |
| Retention | First 128 valid records in encounter order; count later validated omissions; no per-host map or unbounded allocation |
| Output | One complete frame at most 16,640 bytes; bounded nonblocking writes within the same deadline; no streaming partial events |
| Stop | Parent-owned child/group only; at stop request or three-second deadline, TERM with 100-ms grace then KILL; no claimed hard reap/FD-close time; independently prove terminal ownership or prevent replacement/pre-arm apply |

Idle/zero capture reads spend attempt budgets and mean no retained source data,
not EOF or absence of denied traffic. A normal capture-window end or capture-input
cap can produce a complete finite sample only after every returned read validates.
The retained-record cap limits sanitized output and counts later validated
omissions; it does not permit skipping the rest of a returned read. These cases
retain explicit gap/cap flags. Grant-read or result-write attempt exhaustion,
incomplete output, malformed input, mapping mismatch, deadline or setup/stats
failure makes the whole epoch unavailable. Exceeding the byte/record validation
cap for a complete returned read also refuses the whole epoch. Parent accepts
only exact frame plus EOF, successful exit, actual terminal ownership and
still-current grant, all before its independent spawn deadline. EOF alone, an
exit code or the child's own cleanup/timing claim is insufficient.

Snapshot BIOCGSTATS once at end, no post-attach flush/reset. Exported `bs_drop`
is a 32-bit residue/lower bound for descriptor overflow, with wrap count unknown,
even if zero. Do not expose unfiltered `bs_recv`, raw bh_drops or infer lifetime
loss. Known sanitized omissions, source overflow lower bound, unread/idle gaps,
attribution refusal and unavailable epochs remain separate. Limits do not cap
offered packet rate, native log production, CPU or other listeners. The parent
journal's token bucket/slots/TTL and future public authenticated view remain
separate unimplemented work.

## Proposed private binary frames

These are proposed fixed guardian-child encodings, not current APIs or runtime
grants. All multi-byte integers are big-endian, all reserved bytes zero, no
trailing bytes. Profile/interface text is ASCII with mandatory NUL and zero
padding. IDs use existing `[a-z][a-z0-9-]{0,31}`. Length-prefixed ID fields are one
length byte plus 32 data bytes: length 1–32, no embedded NUL, unused data bytes
zero; a full 32-byte ID has no terminator. Labels similarly have one length byte
plus 48 data bytes: length 1–48, no embedded NUL, unused bytes zero and exact
installed compiler label. Frame parsing uses checked byte
offsets, not C structure packing. Unknown version/enum/flag/length refuses.

### AXLG grant: 256-byte header plus N × 240-byte entries

N is 0–32; exact size is 256–7,936 bytes, hard cap 8,192. Header fields:

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 4 | ASCII AXLG |
| 4, 5, 6, 7 | 1 each | Version 1, profile 1, N, reserved |
| 8, 12 | 4 each | Exact total length, reserved |
| 16, 32 | 16 each | Boot cookie, authority epoch |
| 48 | 8 | Nonzero authority sequence |
| 56 | 16 | Reader epoch |
| 72, 104 | 32 each | Installed artifact SHA-256, policy revision SHA-256 |
| 136 | 48 | Exact compiler-profile text with NUL/zero padding |
| 184 | 4 | Native enumeration ticket (observation only) |
| 188 | 16 | Native PF checksum (observation only) |
| 204 | 4 | Expected native rule count, at most 4096 |
| 208 | 48 | Reserved |

Each entry: sample index at 0 (4 bytes), paired-deny index at 4 (4), family at 8
(1; private enum 4 or 6), reserved 9–11, interface at 12 (16; at most 15 text
bytes), rule ID at 28 (33), source-zone ID at 61 (33), destination-zone ID at 94
(33), sampler label at 127 (49), deny label at 176 (49), reserved 225–239.
Entries are source ordered, sample indices unique/below native count, paired deny
index exactly sample+1. Family/interface/IDs/labels must agree with the trusted
installed catalog. No authority boolean, native command or producer-safe bit.

### AXLM result: 256-byte header plus K × 128-byte records

K is 0–128; exact size 256–16,640. Outcome 0 is a complete finite sample;
outcome 1 is no-selection (N=0 only, K=0, no device/statistics), not measured
empty traffic. Header fields:

| Offset | Bytes | Field |
|---|---:|---|
| 0 | 4 | ASCII AXLM |
| 4, 5 | 1 each | Version 1, outcome |
| 6 | 2 | Flags: bit 0 capture-window end, bit 1 capture-input cap reached, bit 2 retained-record omissions; others zero |
| 8, 12, 14 | 4, 2, 2 | Exact total length, K, reserved |
| 16, 32, 48 | 16 each | Reader epoch, boot cookie, authority epoch |
| 64 | 8 | Authority sequence |
| 72, 104 | 32 each | Installed artifact SHA-256, policy revision SHA-256 |
| 136, 140 | 4 each | Attached elapsed ms, child-entry elapsed ms |
| 144 | 4 | Source overflow lower bound (32-bit snapshot; unknown wrap) |
| 148, 149 | 1 each | Loss-kind 1 for native lower bound, reserved |
| 150, 152 | 2, 4 | Parsed record count, known retained-record omissions |
| 156, 157, 158, 159 | 1 each | Capture read attempts, successful capture reads, capture poll attempts, stats state (1 available) |
| 160 | 4 | Reserved |
| 164 | 48 | Exact compiler-profile text |
| 212 | 4 | Native release-profile enum 1 (candidate 7.9 AMD64) |
| 216 | 40 | Reserved |

For no-selection, flags/capture/count/loss/I/O/statistics fields are zero;
loss-kind 0 and stats state 0 mean not observed. Other bindings remain exact.
Each record: ordinal at 0 (4; contiguous zero-based), ingestion elapsed ms at 4
(4), family at 8 (1; 4/6), kind at 9 (1; explicit-deny-match=1), enforced ingress
direction at 10 (1; 1), reserved byte 11, rule ID at 12 (33), source-zone ID at 45
(33), destination-zone ID at 78 (33), reserved 111–127. Ingestion time is
nondecreasing and no greater than attached elapsed, not packet time. Count and
omission arithmetic must agree with the fully validated native records.
Child-entry elapsed is duration metadata, not evidence of meeting the parent's
spawn deadline. The parent uses its independent spawn/terminal observations and
rejects work crossing its deadline; no child clock or reported elapsed value can
extend the grant. Cooperative attached elapsed is at most 1,000 ms and child-entry
elapsed at most 3,000 ms on an accepted result. Fault-time FD retention remains
unqualified until independently proved cleanup; a stuck child produces no
accepted sample or replacement authority.
AXLM counters at 156–158 describe the capture phase only. Grant/result attempts
and their polls are independently charged to their phase caps and the global
32-poll cap; they are not added to these fields or silently excluded from budget
enforcement. Successful output does not turn earlier grant/output exhaustion
into a capped sample.

On any error stdout has no accepted result; no partial frames are admitted.
Proposed fixed exits 64 bad grant, 65 setup, 66 framing/mapping, 67 deadline,
68 validation cap, 69 internal error help parent status only. The parent never
parses raw stderr and overrides all child claims when cleanup/authority is
uncertain. Broken/stalled output is unavailable. No pcap, stdout diagnostics or
fallback to another compiler profile.

## Evidence and gates

Retained inputs match the parent L-D01/1 archive hashes. Key source hashes:

| File | SHA-256 |
|---|---|
| `sys/net/if_pflog.h` | `cf8dde98211a9dd26e8d3f91ca63e67d1a45e2eac46fb47a0d0c3de1ddc89dad` |
| `sys/net/bpf.c` | `ae63aaff5b651dcef76b26d438e5b8118973146b4572cca19b120c772c060846` |
| `sys/net/bpf.h` | `cbf7a1afdc427d00f8a2e350aa9a5b09f1e33f2cea3ae67701e676862a0c3a8c` |
| `sys/net/pfvar_priv.h` | `0c38aa822aa011cec013e5f5f52294e323eef946a206a1cfdabb2180eb06691e` |
| `sys/net/pf_ioctl.c` | `9298aba8b1b40a61eaf423b0606270b03d7715abfa50a3626fffc8a4897c32d4` |

Source/manual analysis is retained-release evidence, not native ABI, supported
runtime, release-signature refresh or permission to open a device. BPF setup and
lock semantics are at `bpf.c:775–802,1120–1165`; reads at `448–566`; counters
at `686–703,990–996`; host framing/word alignment in `bpf.h:49–73,139–166` and
`bpf.4:478–536`. Final pledge `bpf` is stats-only for BPF ioctls.

| Gate | Current state | Required before usable runtime attribution |
|---|---|---|
| G-AUTHORITY | Fixed guardian boundary adopted; realization unimplemented/unqualified | Actual separate capture authority, caller/executable/device/sink ownership, immutable installed-map provenance, identity/confinement |
| G-PREARM | Confirmed-only/pre-arm tradeoff adopted; interlock unimplemented/unqualified | Independently qualified pre-arm terminal cleanup interlock under Core #45; already-armed watchdog never waits |
| G-PRODUCER | Unresolved | Complete source/native old-producer exclusion and all historical/state/import/restart/ABA lineage; narrow fresh-path argument insufficient |
| G-INSTALL | Unimplemented | Core #45 confirmed install/write/verifier/recovery authority and exact actual PF mapping; preview/ticket/checksum alone insufficient |
| G-PRIVACY | Unrun | Native ABI/DLT/framing/filter delivery; secret sentinel exclusion, filter-before-attach and all source enum/index cases |
| G-LIFETIME | Unrun | Fixed caller/FD/namespace, immutable map, privilege drop/pledge/unveil, read-only/locked behavior, cancellation/reap/restart/slow output |
| G-RESOURCE | Unrun | Owned native idle/load/overflow CPU/memory/FD/buffer/deadline evidence at these limits, including counter wrap uncertainty |

This packet changes documentation only. No generic broker, capture implementation,
kernel patch, public endpoint, deployment or stronger PF guarantee is introduced.
