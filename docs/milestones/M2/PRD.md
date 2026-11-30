# M2 product requirements

Status: **Proposed; unimplemented and unqualified.** Date: 2026-10-16.
Owner: Cam. Tracks Core #44; extends EW-001/002/006/010/014.
Related: [packet](README.md), [EDD](EDD.md), [Test Design](TDD.md).

An operator describes allowed traffic, reviews its actual public exposure and
connection disruption, temporarily activates a qualified policy, then explicitly
confirms it through a freshly verified management path. A failed or abandoned
change restores the last confirmed policy without relying on the web process.

| ID | Required behavior | Acceptance |
|---|---|---|
| POLICY-01 | Typed zones, numeric networks/services, ordered access and explicit translation; stable object and policy identity | P-INPUT, P-CANON, P-LOWER |
| POLICY-02 | Default deny, required qualified IPv4/IPv6 control traffic, no implicit inter-zone or gateway access | P-FLOW, P-IPV6 |
| POLICY-03 | Publishing links original destination/port, translated destination/port and one exact authorization; NAT alone grants nothing | P-NAT, P-EXPOSURE |
| POLICY-04 | Inspectable generated artifacts, bounded native syntax check and semantic/exposure diff before apply | P-PLAN, P-LOWER |
| CHANGE-01 | Exact ownership, policy sequence, boot context, compiler, native PF and topology bindings; stale/drift rejection | C-DRIFT, C-RACE |
| CHANGE-02 | One apply at a time, durable recovery intent before mutation, independent deadline and idempotent request outcomes | C-JOURNAL, C-FAULT, C-REPLAY |
| CHANGE-03 | Disconnect-all-state consequence acknowledged; observed active policy stays distinct from confirmed/persistent policy | C-STATES, C-STATUS |
| CHANGE-04 | Fresh trusted path proof and explicit authenticated confirmation; timeout/restart cannot silently confirm | C-PATH, C-CONFIRM |
| CHANGE-05 | Recovery-first boot; ambiguous journal/persistence refuses new changes; local-console recovery remains possible | C-BOOT, C-STORAGE |
| CHANGE-06 | CLI/JSON/full-page Console/no-JS use the same plan, acknowledgement and job outcomes | C-CONSUMER |

## First profile and bounds

The first target is routed OpenBSD 7.9 AMD64 with PF already enabled by a prepared
fixture and explicitly owned by Arxwall. Use static existing interface/address/
route assignments, routing domain zero, IPv4 and IPv6 filtering, IPv4 source NAT
and TCP/UDP IPv4 destination translation. This does not provision WAN/LAN/DMZ,
DHCP, DNS, VPN, IPv6 delegation or boot integration; those keep their owning
milestones. No inference that a same-subnet flow crosses the gateway.

Proposed hard limits: 256 KiB decoded policy, 16 zones, 64 bound interfaces,
256 services, 512 access rules, 128 translations, 64 prefixes per endpoint,
32 port ranges per service, 1 MiB generated PF artifact and 2 MiB public plan
response. Reject expansion over 4096 native rules before mutation. No truncation
or partially applied policy. These are reviewable safety bounds, not measured
network scale or throughput support.

A plan expires after five minutes and binds one candidate. The guardian permits
one outstanding apply. Its confirmation-admission deadline is fixed at 120 seconds
from successful arming **before** any native mutation; activation time consumes
this budget. No admission-timer reset, extension, pause or confirmation by expiry. The
maintainer's 2026-10-22 [watchdog decision](../../adr/0029-guardian-watchdog-boot.md)
permits timely admitted confirmation to settle durably afterward, without a
competing rollback. Admission is not confirmed success. A lost response/reset may
select the candidate only through qualified authoritative recovery. Hardware,
storage fencing and recovery-first boot remain unqualified; writes stay disabled.
Performance targets and supported fixture sizes need separate measured receipts.

## Operator review and failure behavior

Show policy revision and authority sequence, native drift/ownership result,
rendered artifact hash, per-family access and published exposure changes,
management-path impact, all-state disconnect warning and recovery deadline.
Names/descriptions are escaped display text, never native syntax or authority.
Zero Internet publications must be distinguishable from unavailable analysis.

A lost apply response is an unknown outcome: read the same job using its
idempotency key, never automatically issue a new apply. “Activated” means only
that the declared native stages completed; it does not mean confirmed, persisted,
healthy DNS/VPN or end-to-end application reachability. Failed confirmation
leaves the original deadline armed. Failed rollback is a recovery emergency,
not a successful restoration or a reason to disable PF/open a bypass.

Every actual change and restoration deliberately clears PF states; existing TCP,
UDP/NAT associations and management tunnels may disconnect. Rollback restores
policy intent, not previous sessions, packet delivery or elapsed traffic. A
no-op candidate at the exact current authority context returns no-op without
mutating PF, flushing states or creating a confirmation window.
