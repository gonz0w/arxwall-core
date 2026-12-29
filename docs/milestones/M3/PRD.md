# Basic gateway setup

[Core #48](https://github.com/gonz0w/arxwall-core/issues/48) leads the
[network milestone](https://github.com/gonz0w/arxwall-core/issues/26).
The [base profile](../../product/base-profile.md) defines the required outcome.
This first increment lets an operator prepare an editable proposal before
assigning hardware. No imported values are trusted as observations.

| Requirement | Operator outcome | Acceptance |
| --- | --- | --- |
| #48 | Select distinct uplink and internal roles, including a two-port choice. Identify conflicts with known routes and VPNs. | BASE-07,09 |
| #49 | Review internal DHCP options and split pools around exclusions and reservations. | BASE-01,02,06 |
| #50 | Keep a stable local DNS and time endpoint with an explicit resolver policy. | BASE-08,11,13 |
| #51 | Preview distinct internal IPv6 networks only with enough delegated space. | BASE-03,07,10 |
| #52 | Review the consequences for access, administration, publishing and source NAT. | BASE-03,04,05,11 |
| #122 | Fix a field without losing the draft and reuse the same input in the CLI. | BASE-14 |

The [design](EDD.md) and [test plan](TDD.md) separate profile review from
installed service behavior. The latter requires the confirmed generation,
fresh path, whole-network rollback and explicit confirmation in BASE-12.
No authority, deadline, live interface discovery or activation is implied by review.

## Recoverable configuration component

For #48–#51, an operator can compile a Console download into inspectable
interface assignments, DHCP scopes, Unbound policy, NTP listeners and IPv6
advertisements. Reject a stale topology or unavailable lease before mutation.
Preserve the prior service generation through interruption. Require a fresh,
attempt-specific confirmation after activation and restore the last confirmed
generation on failure or expiry. Exercise this on disconnected virtual ports.
The installed gateway still requires the full BASE-12 path including PF,
WAN, lease continuity, independent authentication and recovery-first boot.

## Installed policy selection

For #48–#51, an operator with preassigned service links can review the
exact service exceptions alongside the rest of the firewall policy. Keep
management separate. Require an independent LAN confirmation before an
installed reader can identify the matching service configuration. Verify
that clients on each isolated link obtain their own IPv4 lease and IPv6
prefix and can use their own gateway for DNS. Retain the deployment gates
above even when this check succeeds.

## Repeat changes and recovery on the installed test appliance

For #48, keep an operator able to review a second change after normal
client traffic. A rejected review must release its slot without authorizing
the next request. Withhold confirmation of a change removing service access.
Require the previous PF rules and matching services to return automatically.
Test this separately from cold boot, with the same authenticated LAN verifier,
hardware watchdog settings and deadline as a normal change. Keep the
production gate closed until the complete network transaction is qualified.

## Reuse a gateway draft

For #48, #49, #50 and #122, let an operator reopen the service settings
of an existing gateway policy, edit DHCP and DNS in Gateway setup, save
the reviewed draft and compare a proposed policy offline. Preserve all
other policy decisions. Require a separate observed plan for any activation.

For #122, show operators each change from the opened draft before download.
Preserve the comparison through corrections and distinguish it from live state.

## Prepare a managed static change

For #48 and BASE-12, prepare the address and next-hop changes in the
commissioned static recovery scenario without editing policy JSON by hand.
Keep network ownership, management, delegation and policy intent fixed.
Offline review must not register the candidate or authorize a change.

## Interface name check

For #48 and #122, let the operator check proposed port names against a
dated observation before saving a draft. Distinguish an absent name from
unavailable evidence and keep offline review usable in both cases.

For #48 and #122, warn when a supplied IPv4 network overlaps an observed
network on another interface. Show the routing domain so the operator can
distinguish intentional reuse from a potential conflict.

## Review observed IPv4 routes

For #48 and #122, let operators spot proposed IPv4 subnets that intersect
non-default routes through other interfaces. Identify the route, outgoing
interface and observation. Leave the draft editable when routes are missing.

## Delegated network review

For #51 and #122, show overlaps between assigned internal IPv6 /64s and
observed addresses or routes through other interfaces. Report availability
for each route family separately. This draft cannot establish ISP support,
advertisement behavior or transit isolation.

## Edit individual DHCP entries

For #49 and #122, let operators add a reservation or static exclusion
and remove an entry by address without rewriting the entire list.
Show the resulting dynamic ranges before download. Preserve other edits.

## DNS and time review

For #50 and #122, show the internal DNS and time addresses for both
address families. Highlight a forwarder that matches an observed local
address and explain the consequences of upstream loss and the limits of
DNS enforcement.

## Review DHCP assignments

For #49 and #122, show reservations and exclusions separately for each
active zone. Identify reservations that match observed gateway addresses
without confusing exclusions with client assignments.

## Check dynamic DHCP pools

For #49 and #122, help an operator identify a gateway address that the
draft could lease to a client. Show how to correct the affected range.
Keep reservations and exclusions separate from available addresses.

## Static WAN upstream review

For #48 and #122, help operators spot a static upstream gateway that
matches an observed address on the appliance, including a WAN alias.
Identify the interface and routing domain so the operator can check
planned changes before deployment.

## Review IPv4 default routes

For #48 and #122, compare the proposed WAN interface and static upstream
gateway with each observed IPv4 default route in table 0. Distinguish an
empty result from unavailable observations. Keep backup routes visible.

## Review IPv6 default routes

For #51 and #122, let operators compare the proposed WAN port with
each observed IPv6 default route when reviewing a delegated network.
Preserve scoped next hops and distinguish unavailable observations from
a current table without a default.

## Review a tagged DMZ

For #48 and #122, show the proposed VLAN device and LAN parent. Identify
a name already in use without requiring a virtual interface to exist before
setup. Keep switch configuration and isolation checks explicit.

## Compare proposed IPv4 addresses

For #48 and #122, help operators distinguish a planned address change
from a prefix length change or an address already present on a selected
interface. Keep unknown WAN leases explicit and the draft editable.

## Compare delegated gateway addresses

For #51 and #122, help operators spot an IPv6 gateway address or prefix
length change on LAN and DMZ before renumbering. Keep the managed address
distinct from any other host in the same delegated network.

## Plan LAN reconnection

For #48 and #122, help operators recognize how changes to a reopened
draft affect LAN access. Distinguish port moves, gateway address changes
and network changes. Point operators to the affected fields and remind
them to verify the management and recovery paths before deployment.

## Review dynamic DHCP capacity

For #49 and #122, show how many IPv4 addresses each active zone can
offer dynamically after withholding the gateway, reservations and
exclusions. Distinguish the proposed capacity from live availability.

## Restore an opened setting

For #122, let operators restore one changed field from an opened draft
without discarding their other edits. Keep related conflicts correctable
and retain the original comparison until the draft is reset or replaced.

## Review DMZ connection changes

For #122, explain when an edited DMZ requires a different physical
connection, a switch VLAN change or a plan for disconnected hosts.
Ignore edits to inactive connection fields.

## Update a DHCP entry by address

For #49 and #122, let an operator replace a reservation's device or
convert between a reservation and an exclusion in one review. Keep the
address withheld from the dynamic pool throughout the edit.

## Review DHCP address reuse

For #49 and #122, identify addresses listed as exclusions or reservations
in an opened zone that the proposed pool could assign dynamically.
Distinguish a draft comparison from evidence that a host is still active.

## Review reservation device changes

For #49 and #122, show when a reviewed DHCP reservation keeps its IP
but changes its device address. Help operators avoid assigning an IP
to a replacement device while the previous device still uses it.

## Review DNS forwarding changes

For #50 and #122, show which upstream resolvers are added or removed
when editing an opened draft. Explain the effect of switching away from
an external filtering resolver before deployment.

## Plan IPv6 delegation changes

For #51 and #122, explain the client impact of adding, replacing or
removing an IPv6 delegation in a reopened draft. Show proposed internal
networks and service addresses without assuming live ISP support.

## Review offline replacement scope

For #48 and #122, show before download which changed fields go beyond
DHCP and DNS replacement. Distinguish same-subnet host changes from
edits requiring a different network plan. Never infer the installed
policy profile or grant deployment permission.

## Preview service edits on the opened network

For #48 and #122, let an operator review just the DHCP and DNS changes
from a mixed proposal without discarding edits to the network. Preserve
the opened network settings and require validation before download.

## Preview managed static edits

For #48 and #122, separate same-subnet IPv4 host and next-hop changes
from unrelated network edits in an opened static draft. Retain DHCP
and DNS inputs for review and preserve the mixed proposal separately.

## Review DHCP WAN network conflicts

For #48 and #122, when a DHCP WAN address is unknown, warn if an
observed IPv4 network on the selected uplink overlaps an entered route
or VPN network. Do not infer lease ownership or change the draft.

## Review routes for DNS forwarders

For #50 and #122, let operators identify the most specific observed IPv4
route prefixes matching each proposed forwarder. Distinguish default-only
matches and missing routes from evidence that DNS works.

## Edit one routed or VPN network

For #48 and #122, add or remove one IPv4 or IPv6 network used for
conflict review without rewriting a list. Preserve other draft edits
and make clear that these entries do not install routes or tunnels.

## Review routed and VPN network overlaps

For #48 and #122, identify IPv4 and IPv6 destinations shared by the
draft's routed and VPN networks. Keep intentional overlaps editable
and downloadable. Do not imply that a particular path is active.

## Review upstream IPv4 translation

For #48 and #122, help operators recognize private WAN and provider
shared address space when testing behind another router. Explain the
possible impact on incoming connections without claiming that upstream
translation or public reachability has been verified.

## Review DMZ access changes

For #52 and #122, show operators which new connections the proposed
DMZ defaults would allow or deny when enabling the zone or changing
access. Make saved permissions visible even when their values were
unchanged while the DMZ was off.

## Review DHCP reservation moves

For #49 and #122, show when a reserved MAC address moves to another
IPv4 address or internal zone in a reopened draft. Help operators check
lease renewal, address dependencies and access before deployment.

## Review DHCP assignment changes

For #49 and #122, show when an excluded address becomes a reservation
or a reserved address becomes an exclusion in the same zone. Identify
the affected device and explain what the operator should check.
