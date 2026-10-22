# Appliance watchdog and recovery-first boot

Status: **Adopted for source implementation only, 2026-10-22. Native behavior,
hardware, storage fencing and writable startup remain unqualified.**
Tracks Core #45; amends [ADR 0026](0026-policy-recovery-transaction.md), the M2
[EDD](../milestones/M2/EDD.md) and [confirmation contract](../contracts/change-plans-v1.md).
Maintainer approval: conversation `Sentinel_56996e06d9e88191b201f6dd31fa8856`.

Use one minimal root C guardian backed by a qualified appliance hardware watchdog.
It alone feeds the device; stock watchdogd or a helper must not feed independently.
Stagers cannot publish authority and must be retired before arming. Core/Console
failure does not remove the guardian. Guardian death/stall instead relies on the
device reset and recovery-first boot, not an invented software replacement fence.

The fixed 120 seconds from successful arming now bounds **confirmation admission**.
Fresh path proof and explicit authenticated confirmation must be accepted in that
window by the one decision owner. Before admission, expiry chooses recovery. It
cannot start a concurrent restore while old native work may still finish. After
admission, that execution enters committing and cannot race rollback against the
authority publisher. Durability may settle after 120 seconds. No overall settlement
deadline is added. Success still requires qualified durable authority, installed
policy agreement and job identity. A lost reply/reset may resolve to the candidate.

Feeding follows known same-thread progress. Ordinary heartbeats cannot feed while
committing. Each known completed synchronous file-sync, namespace publication,
directory-sync and installed-verification stage may feed once, in order. Blocked
or uncertain work cannot feed; no detached feeder runs during it. Stage hooks are
private implementation boundaries, not accepted client assertions or receipts.

Unknown hardware is unsupported, never emulated. Refuse a nonzero existing period,
unqualified device/profile, unavailable sysctl or unsupported actual readback.
The qualified period bounds only last-feed-to-reset initiation. It does not prove
completed rollback, reset completion, boot time, disk durability or cancellation.
All uncertainty retains ownership; no automatic restore/disarm/retry is a fence.

A root-owned early boot gate must control managed PF loading and IPv4/IPv6
forwarding before ordinary startup can override the decision. Read protected
authoritative records with matching journal/job/epoch/sequence/bundle lineage.
A checksum-valid candidate or a timestamp is not authority. Resolve old/new only
under qualified filesystem and reset/controller semantics; ambiguity blocks
forwarding and enters local recovery. Later ordinary PF/sysctl startup must not
replace that authority. A late package rc.d hook is insufficient.

Reset may abruptly interrupt appliance traffic and lose unrelated unsynchronized
data. Source adoption grants no operational reset, sysctl/watchdog configuration,
host/hypervisor control, deployment, native campaigns, capture or credentials.
Guest hardware absence does not authorize a host reset. Full native/hardware/
reset-storage/boot/authority/verifier/resource qualification remains mandatory.
The [first source slice](../milestones/M2/guardian-watchdog-source.md) leaves both
installed guardian and boot entries refusal-only; it creates no positive factory.

The alternative is to keep the old hard durable-commit deadline and leave writes
unavailable pending another reviewed arbitration/fencing design. An external
authority would add independent security, service-availability and recovery scope;
none is adopted. The temporary-only writable alternative is also not adopted.
Capture still requires installed-map authority, producer lineage and old-reader
retirement before arming. An armed watchdog never waits for capture cleanup.
Stock PF and the deferred #97 platform backlog remain unchanged.
