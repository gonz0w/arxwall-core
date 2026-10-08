# Arxwall product specification

Status: Proposed specification, ready for maintainer review.
Owner: Cam (@gonz0w). Date: 2026-10-08.
The requirements reflect the maintainer's discussion; proposed implementation
choices and numerical budgets remain subject to review and measured evidence.

## Purpose and users

Arxwall is an open-source OpenBSD firewall for homes, labs, small businesses,
and routed server environments. It supplies a dependable native firewall,
understandable network policy, useful monitoring, and recoverable operation.
It must work with arbitrary storage and compute platforms. No deployment requires
Horvium NAS, BSD Cloud, a hosted account, a subscription, or Internet telemetry.

The reference lab has one fiber uplink, an existing AMD64 OPNsense appliance,
TrueNAS SCALE, and a Proxmox cluster. Their planned replacements are Arxwall,
Horvium NAS, and BSD Cloud. This is a lab profile, not a fixed supported topology.
Appliance specifications, NICs, fiber speed, VLANs, ISP IPv6 delegation, and VPN
client needs are unknown and must be recorded before hardware qualification.

## Required outcomes

| ID | Requirement | Acceptance milestone |
|---|---|---|
| EW-001 | Manage routed IPv4 and IPv6 networks, VLANs and DMZs; describe traffic that bypasses enforcement | M2–M3 |
| EW-002 | Supply stateful filtering, explicit inter-network access, NAT/port forwarding, anti-spoofing, normalization, and bounded resource defenses | M2 |
| EW-003 | Support remote-access and site-to-site VPN with post-tunnel access policies and VPN NAT traversal | M4 |
| EW-004 | Supply DHCPv4, validated IPv6 addressing/delegation profiles, external DNS integration and optional basic local resolution | M3 |
| EW-005 | Show health, traffic history, connections, rule counters, blocked events and published exposure with timestamps and honest gaps | M1, M5 |
| EW-006 | Review changes, detect stale plans/drift, validate configuration, apply with independent timed rollback, and recover after restart | M2 onward |
| EW-007 | Support controlled application mappings through UPnP IGD/NAT-PMP/PCP after protocol/dependency review | M6 |
| EW-008 | Qualify native advanced capabilities including queues, routing domains, redundancy and optional service publishing without requiring plugins | M5 |
| EW-009 | Use the NAS/FWS BSD Classic theme, semantic HTML5, Go rendering and pinned local HTMX; preserve keyboard and no-JavaScript workflows | M1 onward |
| EW-010 | Keep enforcement independent of console/controller availability and remote integrations | Every native milestone |
| EW-011 | Ship auditable installs, updates, backups, secret handling and native recovery procedures | M7 |
| EW-012 | Add intrusion detection and prevention in later separately qualified phases | M8 |
| EW-013 | Require explicit review of third-party applications, dependencies and policy feeds | Every dependency decision |
| EW-014 | Keep builds, fixtures and compatibility profiles usable by outside contributors and independent deployments | M0 onward |
| EW-015 | Ship a guided basic gateway profile with WAN/LAN/DMZ, DHCP, DNS/time, automatic outbound NAT, safe access defaults and no plugin requirement | M3, M7 |

## Network and protection behavior

The [basic gateway profile](base-profile.md) is the default first-use path:
WAN/LAN/DMZ, DHCP on both internal networks, local DNS/time, outbound NAT and
visible access defaults. External DNS remains an explicit supported choice.
The suggested subnets and hardware role assignments are editable and validated.

Network objects have operator-chosen names. Additional profiles may suggest WAN,
Clients, DMZ, Storage, Applications, Guests, and Management; these are editable
roles rather than reserved interfaces or fixed device counts. DMZ access is
explicit and includes outbound policy, not merely inbound port forwarding.

The setup flow presents a client profile with ordinary outbound access and
restricted server/storage/management profiles with explicit dependencies. The
operator chooses the profile. The basic profile explicitly permits LAN-initiated
DMZ access and restricted DMZ Internet egress; other inbound/inter-zone access is
denied unless an explicit policy permits it. Generated rules preserve required
IPv6 control traffic. NAT is address translation and never presented as a substitute for policy.

Security controls use applicability checks. SYN defenses, connection limits,
queues and routing constraints must explain consequences and topology limitations.
No local firewall promises protection from attacks that saturate the upstream
fiber link. No UI claims payload inspection for encrypted traffic it cannot read.

Automatic application mappings are disabled until enabled for named networks.
They may target only the requesting host under reviewed address validation;
third-party target requests are denied by default. They use allowed port ranges,
maximum lease durations, quotas, conflict checks, audit, visible exposure and
immediate revocation. Expired mappings fail closed. Protocol client identity is
limited by the network; IP/MAC addresses are not strong authentication. M6 must
qualify anti-spoofing and replay/restart behavior for every supported protocol.

DNS policy names approved resolvers and monitors their health. External DNS
servers can own domain blocking and upstream recursive resolution/validation. The
basic gateway uses local caching/validating resolution by default so standalone
installations work immediately; an explicit external forwarding mode supports
Pi-hole and the DNS project without silently bypassing them on failure. Blocking
port 53 or 853 does not prove prevention of DNS over HTTPS or DNS inside arbitrary encrypted tunnels.
The UI explains that enforcement boundary and supports explicit egress profiles.

## Primary workflows

1. Set up a standalone WAN/LAN/DMZ gateway from validated defaults, or inspect an
   existing OpenBSD system without changing its network.
2. Define networks and allowed services; inspect generated configuration.
3. Review effective exposure and a change diff before a temporary apply.
4. Confirm a change through a fresh authenticated management connection or let
   the independent recovery component restore the previous generation.
5. Publish a service with destination, NAT mapping, access policy and health in
   one workflow; distinguish that from application payload protection.
6. Inspect a blocked connection and its available rule/NAT/route evidence.
7. Connect VPN users/sites and assign their access.
8. Export an encrypted recovery bundle, restore it on compatible hardware, and
   verify changed interface assignments before applying it.

## Quality and release evidence

Requirements are targets until their Test Design gate passes at an identified
source revision. Benchmarks name packet size, bidirectional load, connection
rate, features, NIC/driver, CPU/RAM, power management and tunnel encryption.
No throughput claim follows from a cross-build, VM smoke test or large-packet
single-flow result. Accessibility targets WCAG 2.2 AA with manual verification.

Initial public release requires M1–M7 qualification for advertised profiles;
advanced profiles may be withheld individually with clear support labeling.
IDS/IPS is intentionally a later release and cannot be advertised as present.
An unresolved DHCPv6, PPPoE, multi-WAN or mapping requirement is a compatibility
gap, not silently equivalent support. Installer and migration gates must pass
before replacing the reference appliance.

## Scope boundaries

Arxwall does not host general applications, storage services or virtualization.
A general plugin marketplace, compulsory cloud controller, automatic policy
learning/enforcement, blanket TLS interception, and speculative Linux-specific
networking infrastructure are outside the initial product. Read-only import of
OPNsense configuration may assist migration later; semantic equivalence must be
reported field by field and never inferred from a successful parser.
