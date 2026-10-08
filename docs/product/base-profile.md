# Basic gateway defaults

Status: Proposed implementation defaults. The maintainer confirmed on 2026-10-08
that the base configuration must work with a DMZ, DHCP and ordinary network basics
without assembling plugins or hand-writing firewall rules. This profile implements
that requirement in M3 and the appliance/setup experience in M7. M1 stays read-only.
Related: [product requirements](PRD.md), [roadmap](../milestones/ROADMAP.md),
[change recovery](../adr/0002-change-safety.md).

## Operator outcome

After selecting WAN, LAN and DMZ interfaces and completing credential setup, a
LAN client receives an address, gateway and DNS settings and reaches the Internet.
A DMZ client receives its own settings and reaches DNS, time and common web/update
services, while unsolicited Internet access and DMZ-initiated LAN access are denied.
No NAS, BSD Cloud, external DNS server, account subscription or plugin is required.
The operator can inspect every generated policy and change every suggested subnet.

## Default network and service settings

| Setting | Basic gateway default | Override or limitation |
|---|---|---|
| WAN IPv4 | DHCP client | Static addressing available; PPPoE is a separately qualified profile |
| LAN IPv4 | 192.168.50.0/24, gateway 192.168.50.1 | Editable; detect overlap before apply |
| DMZ IPv4 | 192.168.60.0/24, gateway 192.168.60.1 | Editable; requires a distinct physical or VLAN interface |
| DHCPv4 | Enabled on LAN and DMZ; .100–.199 in each subnet; 12-hour default lease | Reservations, scope and lifetime editable; avoid static/reserved addresses |
| DHCP options | Local zone gateway, gateway DNS endpoint and gateway NTP endpoint | Derive options from actual selected addresses/services |
| DNS | Local caching/validating Unbound resolver, DNSSEC validation enabled | Explicit external forwarder mode for Pi-hole/the DNS project; no silent fallback |
| Time | Gateway time synchronization and NTP service for internal clients | Internal listeners only; no WAN/DMZ management access granted |
| NAT | Automatic IPv4 source NAT for permitted LAN/DMZ egress on WAN | Stateful filtering remains authoritative; no default port forwards |
| IPv6 | Configure WAN and separate internal prefixes when a qualified ISP profile supplies sufficient prefixes | Preserve needed ICMPv6; no NAT66 by default; never share one /64 between zones |
| Administration | HTTPS on LAN after unique administrator credential setup; local console recovery | No shared factory password; no WAN or DMZ management listener; M1 remains loopback-only |
| SSH | Disabled for ordinary network management by default | Explicit restricted enablement; local console remains available |
| VPN and application mappings | Installed/available as qualified capabilities, disabled until configured | No generated VPN identities or UPnP/NAT-PMP/PCP exposure by default |
| Monitoring | Basic health, interface traffic, DHCP/resolver state and bounded firewall event visibility | No required external monitoring service or unbounded packet logging |

The listed IPv4 subnets are suggestions, not appliance constants. Compare LAN and
DMZ with each other, the acquired WAN subnet, observed routes, configured VPN
networks and static/reserved addresses. A conflict prevents the apply and presents
alternative subnets for selection. Never automatically renumber a live network.
WAN DHCP behavior must work behind an existing private-address router; blanket
RFC1918 source blocking on WAN is not the basic profile's default. Anti-spoofing
still protects the actual local LAN/DMZ and address roles under the qualified topology.

DNS clients use stable per-zone gateway endpoints. Selecting Pi-hole/external
DNS changes the explicit forwarding mode and health checks rather than requiring
clients to know an implementation detail. If those selected resolvers fail, show
the failure and retain the selected policy; do not bypass blocking by silently
switching to public DNS. Forwarding/validation interaction, DNS loops, private
zone handling and IPv6 resolver paths must be tested in the DNS design.
The basic profile advertises preferred DNS and does not transparently intercept
DNS or promise prevention of encrypted-DNS bypass. Strong resolver enforcement
is a separate explicit policy choice with its compatibility consequences shown.

## Default access policy

| Source | Destination | Default behavior |
|---|---|---|
| WAN | Firewall, LAN, DMZ | Deny unsolicited ingress; permit only required scoped WAN control traffic and valid state-related responses |
| LAN | Internet | Permit ordinary initiated traffic, subject to filtering and resource controls |
| LAN | DMZ | Permit LAN-initiated access for trusted client/admin use; operator can restrict it |
| DMZ | LAN and other protected/internal networks | Deny new connections |
| DMZ | Firewall | Permit only scoped DHCP, DNS, NTP and required network control traffic; deny management |
| LAN | Firewall | Permit advertised local services and authenticated HTTPS administration; no broad service bypass |
| DMZ | Internet | Permit TCP 80/443 web/update access and required diagnostics; use gateway DNS/NTP; other services require explicit rules |
| Established replies | Original authorized initiator | Permit state-related responses; no reverse initiation permission implied |

DMZ web egress excludes protected/internal destinations, including WAN-side private
networks. A TCP 443 rule is not application-content inspection. LAN-to-DMZ is an
explicit basic-profile rule, not a universal inter-zone bypass. Additional network
roles start denied unless their selected profile creates visible explicit policy.
Publishing a DMZ service requires a separate explicit NAT/access workflow; creating
a DMZ, DHCP reservation or DNS record never exposes a service to the Internet.

The base rules preserve required DHCP/ARP/IPv6 neighbor and router discovery,
path-MTU/error handling and authorized state responses. M3 must specify these
exactly for the release and test them independently in both address families.
Native normalization, anti-spoofing and adaptive resource defenses are applied
only in qualified combinations; defaults must not break routing or conceal
resource-exhaustion behavior. Bounded denial logging must not flood the appliance.

## First setup and safe application

1. Discover links and identify/select the WAN and trusted LAN. Select DMZ as a
   separate physical interface or a VLAN with operator-selected parent and tag.
   Link state or interface ordering alone is insufficient role assignment.
2. Present editable suggested networks and detect conflicts. DHCP defaults must
   not start on an unidentified or pre-existing managed segment.
3. Establish a unique administrator credential and show the local HTTPS endpoint
   and certificate fingerprint/trust procedure. No credential appears in ordinary
   server logs or repository fixtures.
4. Show a short review: addresses, DHCP ranges, resolver mode, access matrix,
   management path, Internet exposure and recovery deadline. The same validated
   profile remains available to CLI/automation and expert manual setup.
5. Apply through the independent recovery transaction; verify a fresh authenticated
   management connection, client addressing, DNS and Internet reachability.
   Reachability probes support diagnosis and do not automatically confirm a change.
6. Explicitly confirm and persist; otherwise restore the prior confirmed generation.
   Preserve local-console recovery and test restart/reboot at every apply stage.

A three-zone gateway needs three routed interfaces, which may be physical or
VLAN interfaces. On a two-port appliance, DMZ requires a supported tagged LAN
connection and compatible switch. Without that, offer a working WAN/LAN profile
and label DMZ as requiring connectivity; never claim isolation by placing LAN
and DMZ on the same untagged segment. Do not invent VLAN tags or assume the switch
is already configured. Imported systems need explicit ownership/adoption review.

A WAN outage or unsupported ISP profile produces an actionable health message;
it must not reset LAN/DMZ addressing, disable enforcement or silently substitute a
less secure policy. Insufficient IPv6 prefix space is visible and cannot flatten
zone isolation. Until an IPv6 profile is configured, do not advertise downstream
IPv6 routing or permit unmanaged IPv6 transit. The M7 release decides which ISP
profiles are actually qualified.

## Native acceptance

| Test ID | Required result |
|---|---|
| BASE-01 | Fresh LAN client gets correct scope/gateway/DNS/time options and reaches a controlled Internet peer without custom rules |
| BASE-02 | Fresh DMZ client gets the separate scope, DNS/time and permitted web egress; other egress is denied |
| BASE-03 | DMZ cannot initiate IPv4 or IPv6 traffic into LAN/protected networks or reach administration; valid replies remain usable |
| BASE-04 | Unsolicited WAN packets cannot reach either zone or administration; permitted replies and scoped WAN controls work |
| BASE-05 | LAN-initiated DMZ access works by the visible profile rule; its replies do not authorize DMZ initiation |
| BASE-06 | DHCP reservations/static exclusions, renew/rebind/reboot, lease expiry, listener scoping and conflicts behave as documented |
| BASE-07 | LAN/DMZ/WAN/route/VPN subnet overlap and insufficient IPv6 prefixes prevent unsafe activation without silent renumbering |
| BASE-08 | Resolver caches/validates controlled signed/invalid DNS fixtures, avoids loops and survives reboot; external mode does not silently bypass policy on failure |
| BASE-09 | Missing DMZ hardware/VLAN support is shown honestly; no same-segment isolation claim; private-address WAN/double-NAT profile works |
| BASE-10 | Required IPv6 control and path MTU work, parallel IPv6 bypass attempts fail, and prefix changes preserve isolation |
| BASE-11 | Unique credential setup, internal-only DNS/NTP/HTTPS listeners and no factory password/open mapping/exposed service pass independent scans |
| BASE-12 | Failed setup/apply, stale plan, disk full and restart/reboot recover the prior generation, including DHCP/DNS/routes/state effects |
| BASE-13 | Link/WAN/DNS outages preserve local services/policy and show actionable bounded health/event data |
| BASE-14 | Guided HTML/no-JS and CLI setup use the same validated profile; advanced edits preserve review and recovery |

The M3/M7 PRD/EDD/Test Design must map these IDs to exact native tests and record
source revisions, topology, clients and OpenBSD/errata. The profile is a release
requirement, not evidence of implemented behavior. Its native service candidates
come from [DHCP](https://man.openbsd.org/dhcpd.conf.5),
[Unbound](https://man.openbsd.org/unbound.conf.5),
[OpenNTPD](https://man.openbsd.org/ntpd.conf.5) and [PF](https://man.openbsd.org/pf.conf);
exact release behavior remains a qualification gate.
