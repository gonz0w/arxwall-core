# L-R01/1: metadata reader requirements proposal

Status: **Design only; no implemented capture or native qualification.**
Date: 2026-10-20. Refs Core #46; Core #45 remains a prerequisite.
Read [EDD](EDD.md), [Test Design](TDD.md),
[ADR 0030](../../../../adr/0030-pflog-metadata-reader-boundary.md) and the
[parent logging requirements](../PRD.md).

## Goal and scope

Specify a finite reader for the existing
`openbsd-7.9-routed-static-deny-sample-v1` source profile. It converts a qualified
installed sampler's native match metadata to stable intent IDs without delivering
UID/PID, addresses, ports, payload or raw native diagnostics to Core. It does not
activate a preview or add a journal, endpoint, generic capture API or appliance
service. Stock PF 7.9 AMD64 remains the qualification target; Core #97 is deferred.

| ID | Requirement | Acceptance |
|---|---|---|
| LR-01 | Only future trusted confirmed-install authority supplies the immutable mapping; no Core claim or M1 cache grants capture | Wrong/stale/mutable map and wrong caller refuse before device attach |
| LR-02 | Exactly one owned finite reader; stop and independently reap before any new change is armed | No reader while armed; cleanup uncertainty refuses before arming; watchdog never waits |
| LR-03 | Kernel filter admits only exact main-ruleset explicit-deny sampler metadata and returns exactly 44 bytes | Native ABI/filter tests demonstrate secret bytes never delivered |
| LR-04 | Validate native framing, mapping and private frames completely before accepting any batch | Malformed, unknown, mixed, partial or excess data is unavailable, with no partial events |
| LR-05 | Unique authority/reader epochs plus installed artifact mapping and proved producer exclusion bind attribution | Initial, restart, queued, late-producer and A-to-B-to-A cases cannot relabel old events |
| LR-06 | Fixed process, buffer, read, record, syscall, output and deadline budgets | Boundary and exhaustion tests; native CPU/memory/lifetime evidence separately required |
| LR-07 | Sanitized events describe sampled explicit-deny matches, never observed final disposition | Public-facing metadata retains limitations; native packet/log-generation cost remains unbounded by this reader |
| LR-08 | Missing/idle/loss/refusal/unavailable/cleanup-pending remain distinguishable | Zero samples or zero exported drops never means no denied traffic or complete coverage |
| LR-09 | Permanent confinement and closed FD set prevent reader expansion after setup | Wrong executable/device/jail/IDs/FDs refuse; only stats/read/private output remain after pledge |
| LR-10 | Logging never changes policy, clears states, repairs a sink or enables traffic | No mutation fallback, listener, file capture, credential use or shell dispatch |

## Proposed defaults

The guardian enforces a three-second normal-work deadline from trusted spawn;
the child additionally checks three seconds from its own entry. The cooperative
capture window is one second. A stalled child may retain its BPF FD beyond that
window until actual parent cleanup; no hard fault-time close bound is qualified.
Proposed future starts are at least five seconds apart, one reader at a time and
only after proven cleanup. This is intermittent sampling with explicit gaps.
Use a verified 16-KiB BPF buffer, at most four successful reads, eight read
attempts for capture, sixteen capture polls, 65,536 native bytes, 1,024 parsed
records and 128 retained sanitized records. Grant reads and result writes each
have eight attempts and eight polls; all polls share a 32-attempt cap. Output is
at most 16,640 bytes. These are design
limits, not measured native runtime bounds. Parent journal admission/TTL limits
remain separate and unimplemented.

The proposed metadata contains stable rule/source-zone/destination-zone IDs,
family, explicit-deny-match kind, filter-enforced ingress direction, reader epoch
and monotonic ingestion elapsed time. It excludes native rule numbers, labels,
interface names, native wall timestamps, original packet length, flow metadata,
tuple hashes and per-host aggregation. Monotonic ingestion time is not packet
arrival time. Stable IDs themselves remain authenticated administrative data.

## Adopted semantics and remaining gates

ADR 0030 records the maintainer's 2026-10-21 adoption of the fixed guardian
boundary, confirmed-only capture and pre-arm refusal availability tradeoff.
This is source-design adoption, not capture execution or actual installed-map
authority. Ordinary numeric/encoding defaults need no new permission gate.
`G-PRODUCER` is a distinct unresolved technical proof: current
artifact intent cannot establish all historical state/in-flight producer lineage.
The native privacy/lifetime/resource gates are unrun. Core #45 supplies neither a
current guardian operation nor an installed-map receipt today. No success flag,
caller safety assertion, repeated checksum, new BPF FD or source preview fills
those gaps. See the EDD's complete gate table.
