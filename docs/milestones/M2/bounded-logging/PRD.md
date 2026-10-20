# L-D01/1: bounded firewall event requirements

Status: Concrete source-preview design for independent review, 2026-10-20;
no runtime logger, endpoint or native qualification. Refs Core #46,
EW-006/EW-010 and POLICY-04.
Read the [engineering design](EDD.md), [Test Design](TDD.md),
[M2 packet](../README.md) and [policy v1](../../../contracts/policy-v1.md).

An operator should be able to inspect a small recent sample of selected firewall
decisions without turning a denial flood into an unbounded log, disk workload or
new access denial. Loss and unavailable collection must remain visible. This
packet chooses concrete engineering defaults; it does not reinterpret the
existing `log=bounded` token as an implemented capability.

## Required outcome

| ID | Requirement | Acceptance |
|---|---|---|
| LOG-01 | Logging must not grant access, alter rule priority, create state or turn an otherwise allowed packet into a denial | L-SEMANTICS, L-PRESSURE |
| LOG-02 | Distinguish a selected rule match, kernel disposition and actual delivery; none proves application reachability | L-ATTRIBUTION |
| LOG-03 | Use fixed finite input, processing, retained-record and output budgets; report the scope of each bound | L-BOUNDS, L-PRESSURE |
| LOG-04 | Retain only necessary decision metadata; no payload, address, port, user/process identity or traffic capture | L-PRIVACY |
| LOG-05 | Loss, disabled/unavailable collection, stale mapping and restart are explicit; no fresh empty history on failure | L-LOSS, L-LIFECYCLE |
| LOG-06 | Bind every reported rule to the exact installed artifact and generation; uncertain attribution is unavailable | L-ATTRIBUTION, L-LIFECYCLE |

## Chosen first scope and defaults

The first candidate is **explicit enabled deny rules only**, with at most 32
expanded native logging selectors across the whole artifact. Allow-rule logging,
default-deny/control/management logging, state-hit logging and per-packet tracing
remain unsupported. Disabled deny intent stays in policy identity but selects no
event. An unsupported allow with `log=bounded` must refuse even when disabled;
it must not silently become `log=none`.

An event means that a packet reached the exact explicit-deny selector after
earlier quick rules and stock state processing. It is not a receipt that the
kernel completed the subsequent drop, nor a complete count of denied traffic.
Unselected earlier controls, existing states, kernel failures and traffic that
misses every explicit rule are outside this sample. Aggregate PF counters keep
their separate observation semantics.

Each native selector has the fixed stock-PF sampling setting `max-pkt-rate 1/1`.
This is a decaying threshold, not a strict sliding-window rate, random sample or
guaranteed global events-per-second cap. The 32-selector cap bounds artifact
expansion, not kernel CPU, packet processing or input volume. No operator-supplied
rate, native option, capture expression, path or destination is accepted.

The proposed collector admits at most 20 records per monotonic second with a
burst capacity of 40 using one global token bucket. A rejected record consumes no
queue slot. Use one FIFO of 1024 fixed-size 512-byte slots (512 KiB slot storage),
evict oldest on admitted append, and expire records at 15 minutes of monotonic
age. One read contains at most 128 records and 64 KiB encoded bytes; refuse a
larger request. Those are logical application bounds, not measured process RSS
or a bound on kernel generation, BPF buffers or input parsing. No disk history,
automatic export, syslog forwarding or external monitoring dependency is selected.

Only an artifact epoch, monotonic sequence, age, stable access-rule ID, source and
destination zone IDs, address family, ingress direction and the literal event
kind `explicit-deny-match` survive sanitization. IDs come from the immutable
compiled mapping, never native display text or packet content. Public timestamps
are relative ages; raw wall time, native rule numbers, interface/ruleset names,
addresses, ports, UIDs/PIDs and packet bytes are excluded. Fixed enums and bounded
ASCII IDs keep one canonical record within 512 bytes. The proposed detached
record has exactly `epoch` (32 lower-case hex digits), `sequence` and
`age_millis` (unsigned 64-bit decimal strings), `rule_id`, `source_zone_id`,
`destination_zone_id` (existing ASCII IDs, at most 32 bytes each), `family`
(`ipv4`/`ipv6`), `direction` (`in`) and `event_kind` (`explicit-deny-match`).
The epoch is a local continuity identifier, never an authentication capability.
Use the existing restricted canonical JSON rules; exceeding 512 bytes refuses
the record and increments classified loss. No digest of a sensitive tuple is a
substitute for omitting it.

## Availability and loss

Keep collection state separate from records: disabled, unavailable, collecting
or stale, exact artifact binding when available, epoch, last successful ingest
age and saturating counters for source-reported loss, malformed input, attribution
refusal, application-rate rejection, expiration and eviction. A source loss
counter is unknown until actually obtained; it is never manufactured from gaps in
record sequence. Application counters count only records that reached that stage.
Saturation is explicit. They do not count all dropped packets.

A process restart starts a new epoch with unavailable history and explicit
`restart` loss of continuity. A mapping change discards the old queue before
admitting the new binding and reports `artifact-change`; it never relabels old
records. An empty collecting queue means no retained admitted samples, not no
denials or attacks. Queue overflow may lose telemetry but must not block packet
processing, activate a different policy, flush states or invoke recovery.

## Delivery boundary

The source inspection in the EDD identifies a possible deny-only selector, but
does not qualify its syntax, resource behavior or native authority. Existing
F-L01/F-S01/F-P01 compiler entry points continue refusing every bounded-log rule.
Their bytes, profiles and existing evidence remain unchanged. No source-only ring,
simulated event helper or unconnected logger is added as an implementation claim.

L-P01/1 adds a separate explicit-deny source-preview profile after independent
design and literal-vector review. Its chosen fixed sink name is `pflog0`; that
name is a future ownership requirement, never observed availability. Before runtime
collection, qualify its fixed read authority, bounded BPF delivery and sanitized
transport on disposable OpenBSD 7.9 AMD64. M2/Core #45 activation/recovery and
installed-artifact authority remain separate. This packet authorizes no native
campaign, capture device access, listener, service, appliance change or deployment.
