# Base-service functional health

Status: Design reviewed in [Core PR #80](https://github.com/gonz0w/arxwall-core/pull/80) (merged 2026-10-15). Owner: Cam. Date: 2026-10-15.
Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42).
Related: [M1 requirements](../PRD.md), [engineering design](EDD.md),
[Test Design](TDD.md), [ADR 0023](../../../adr/0023-service-health-evidence.md).

The implemented [service process observations](../services/README.md) answer
which accounting names were observed, including stopped and zombie counts.
They deliberately leave functional health and configured enablement unknown.
This packet defines the security and interpretation model under the same issue.
The exact ntpd decision was subsequently reviewed in Core PR #83; its grouped
runtime implementation is under review in
[Core PR #84](https://github.com/gonz0w/arxwall-core/pull/84). The scoped
[native component receipt](../../../research/M1/ntpd-status-component-2026-10-15.md)
records the actual executed candidate and remaining acceptance. Neither review completes Core #42 or establishes appliance support.

## Operator outcome and requirements

An operator should be able to distinguish an observed process, a daemon's local
report, and evidence that a configured network function works. Show the actual
check and its time instead of deriving an appliance-wide green badge from a
process count. An external DNS server, an unused local daemon and an idle VPN
are valid configurations.

| ID | Required behavior |
|---|---|
| HLTH-001 | Keep process presence, configured intent, local functional evidence and end-to-end reachability separate. No dimension supplies a missing dimension. |
| HLTH-002 | Collect only reviewed fixed local reads through the shared scheduler; HTTP, CLI and Console never invoke a check or choose its target. |
| HLTH-003 | Report a named check's satisfied/unsatisfied/unknown result separately from collection status and freshness. A failed attempt produces no new result. |
| HLTH-004 | Retain successful evidence with its original interval and stale projection after failure; missing, unsupported and permission-denied remain distinct. |
| HLTH-005 | Preserve services v1, including literal unknown health/enablement. Any new public resource needs a reviewed exact contract and synthetic vectors before implementation. |
| HLTH-006 | Introduce no service writes, remote probes, caller-selected paths/argv, configuration evaluation, credential access or broader Core privilege. Any required privileged read needs a separate reviewed boundary. |
| HLTH-007 | Qualify native semantics, authority, limits, cleanup, consumer parity and forwarding preservation at named candidates before advertising a check. |

Traceability: M1-001–M1-005, M1-007–M1-009; EW-005, EW-009, EW-010,
EW-014; NATIVE-01, FAIL-01, PRIV-01, CONTRACT-01, LIMIT-01, PERF-01,
NOCHANGE-01, RESTART-01 and BUILD-01.

## Capability map for all current service rows

These are research candidates and interpretation limits, not executable
allowlists or promises of available unprivileged access. Every current service
remains visible through process observations. The scoped ntpd runtime follow-up
below does not implement the other services' functional checks. No zero-result
or unavailable check means disabled or unhealthy.

| Service | Useful evidence to investigate | What still requires intent or another oracle |
|---|---|---|
| dhcpd | Local server/accounting evidence; later, an isolated lease exchange | Serving the intended zone and available lease capacity; probing can allocate leases and affect PF tables. |
| dhcpleased | Local interface/lease state from [dhcpleasectl](https://man.openbsd.org/OpenBSD-7.9/dhcpleasectl.8) | Which interface should use DHCP; a lease alone does not prove usable upstream connectivity. |
| iked | A narrowly selected local status read from [ikectl](https://man.openbsd.org/OpenBSD-7.9/ikectl.8) | Required peers and traffic selectors; zero associations can be valid for an idle responder. Exclude key/certificate and association dumps. |
| nsd | Local authoritative-server status, subject to command/authority research | Required zones and authoritative answers; exclude zone transfers, key material and automatic public queries. |
| ntpd | Fixed [ntpctl status](https://man.openbsd.org/OpenBSD-7.9/ntpctl.8) local synchronization report | Independent clock correctness, trusted upstreams, accuracy and whether this host should serve NTP. |
| rad | Local router-advertisement evidence | Expected interfaces/prefixes and receipt by a client; exclude unsolicited test advertisements. |
| relayd | Narrow aggregation of [relayctl](https://man.openbsd.org/OpenBSD-7.9/relayctl.8) daemon-reported status | Which relays/backends are required; a disabled backend may be deliberate. Exclude sessions, target names and commands that trigger checks. |
| slaacd | Local interface/address state from [slaacctl](https://man.openbsd.org/OpenBSD-7.9/slaacctl.8) | Expected interfaces and IPv6 connectivity; addresses alone do not prove a usable path. |
| sshd | Later, an explicitly scoped local protocol-readiness check | Expected listener/interface and authenticated management usability; a TCP accept is insufficient. No login attempts or host/private-key reads. |
| syslogd | Later, an explicitly scoped delivery/acknowledgment design | Required sinks, durable delivery and retention; injecting a log entry writes data and needs its own design. |
| unbound | Local resolver status, subject to command/authority research | Expected resolution and validation policy; an arbitrary successful DNS lookup does not prove DNSSEC enforcement. |
| unwind | Narrow local resolver report from [unwindctl](https://man.openbsd.org/OpenBSD-7.9/unwindctl.8) | Intended resolver selection and validation behavior; exclude automatic external DNS queries and target inventories. |

The [dhcpd manual](https://man.openbsd.org/OpenBSD-7.9/dhcpd.8) documents
lease persistence and optional PF-table effects. A synthetic DHCP transaction is
therefore an active test with side effects, even if Arxwall sends no explicit
configuration command. Other network/log probes likewise require a separate
side-effect and target-ownership review. This proposal selects none of them.

## First coherent delivery: local ntpd synchronization evidence

Investigate only the fixed `/usr/sbin/ntpctl -s status` operation first. Its
documented result describes local peers/sensors and synchronization; it does not
establish the clock's independent accuracy. Prefer a check labeled
"ntpd reports clock synchronized" over "NTP healthy". A complete unsynchronized
report is valid evidence of that condition, not a collector failure. Optional
service absence or inability to access its socket remains unknown functional
state unless a later intent model establishes that it is required.

The native primitive experiment must establish the exact executable, output
grammar, exit behavior, socket ownership/peer identity and least required
authority on OpenBSD 7.9 AMD64. Do not assume Core can connect because a root
administrator can run the command. A permission failure is useful research;
it is not permission to relax socket modes, join a privileged group or run Core
as root. The [engineering design](EDD.md) fixes this gate and its outcomes.

After that research, deliver the exact privilege decision, public contract,
vectors and test updates together for review. Implement collector/cache/API/CLI
in one coherent PR after that decision is reviewed; include denial, stale and
resource behavior with the successful path. Independent Conformance and Console
consumption retain their respective ownership. Keep these steps in Core #42;
do not create an issue for each command response or failure vector.

## Acceptance boundary

This packet supplies the reviewed cross-service interpretation model, capability
map and a bounded first research action. The subsequent
[native authority/capture receipt](../../../research/M1/ntpd-authority-research-2026-10-15.md)
records root access, collector denial and owned capture bounds at its exact
candidate, including two failed attempts. It does not supply functional-health
evidence or complete the native research rows.
The subsequent [release-pinned protocol receipt](../../../research/M1/ntpd-status-protocol-research-2026-10-15.md)
records authenticated release inputs, independent unsynchronized status brackets,
permanent drop before status I/O and 19 synthetic transport cases. It remains
research: it does not qualify the subsequent product reader. The exact product
privilege/public-contract decision was reviewed in Core PR #83; implementation
and native component qualification are tracked separately in Core PR #84.
The existing 12 services, existing v1 values and all historical evidence keep
their original semantics and tested candidates.

Core #42's cross-service criteria remain open. The ntpd decision is reviewed;
other applicable privilege/contract/test decisions and runtime acceptance remain.

One qualified ntpd check would be a named partial capability, not completion of
functional health for all 12 services or the M1 gate. Any proposed reduction of
the advertised M1 scope must be an explicit maintainer decision with PRD/TDD and
live acceptance updates; unknown fields cannot silently satisfy the requirement.

## Reviewed ntpd decision and runtime follow-up

[ADR 0024](../../../adr/0024-ntpd-status-read-boundary.md),
[service checks v1](../../../contracts/service-checks-v1.md), its
[synthetic vectors](../../../contracts/service-checks-v1-examples.json) and the
[ntpd implementation Test Design](ntpd-TDD.md) were reviewed together in merged
[Core PR #83](https://github.com/gonz0w/arxwall-core/pull/83).
The helper opens its fixed sockets at startup, permanently drops root, then
serves only a typed synchronization predicate. Native connection failure stops
it; explicit operator recovery replaces a privileged reconnecting broker.
The new cached resource preserves services v1 and all other current shapes.

PR83 supplied HLTH-D01's concrete decision, separately from PR80's earlier
interpretation review. It did not implement runtime code or qualify a product.
Core PR84 now groups the fixed C reader, caller-verified client, shared cache,
additive API, CLI and related native faults/recovery. Its scoped native component
gate passed at the exact candidate in the receipt; historical research keeps
its original candidates and scope.
Installed accounts/services, independent consumers, other predicates and
Core #42's cross-service design/runtime criteria remain open.
