# Independent acceptance strategy

Use Core's M1 Test Design as the initial acceptance matrix. Define portable public
contract vectors before implementing clients. Build disposable OpenBSD gateway
and independent source/destination/management peers. Keep every test namespace,
credential and traffic fixture synthetic and disposable.

M1 asserts no changes to native configuration/routes/services/PF generations and
continued pre-existing forwarding through helper/management failures. Later tests
separately qualify IPv4/IPv6, new/established sessions, NAT/tunnels, DNS enforcement
limits, automatic mapping abuse/expiry/revoke, boot recovery and hardware load.

Capture exact Core/Console/Conformance revisions and native/client/hardware
versions. Requirements are not supported until applicable native cases pass.
Cross-builds and VM functional smoke cannot justify throughput or appliance claims.

## Dashboard acceptance planning

Use Core's canonical [dashboard roadmap](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/dashboard-roadmap.md)
and [design targets](https://github.com/gonz0w/arxwall-core/blob/main/docs/ui/dashboard-design.md).
DASH-001–DASH-013 / DASH-T01–DASH-T13 supplement existing M1 acceptance IDs;
planning does not mark any case passed. Future implementation needs its approved
scoped PRD/EDD/Test Design and applicable ADR before changing an oracle.

Retain independent public-vector and raw-page arithmetic, exact table/SVG,
status/gap/generation/authentication and hostile-text checks when reviewing local
uPlot assets and presentation data. Do not import Core/Console internals or share
their rate/aggregation implementation. Approving a new script/data source closure
must not weaken existing assertions or accept remote/inline/unpinned code.
Private rule-worker output cannot satisfy a public capability gate.

Executed CSP, interval/cursor/keyboard parity, light/dark and no-JS behavior,
screen-reader review and 100 repeated HTMX cleanup/memory checks require actual
Safari/Firefox/Chromium with identified versions. An HTTP checker does not execute
these behaviors. Pair public data parity with exact Core/Console/Conformance
source/asset/license receipts on disposable OpenBSD 7.9 AMD64; qualify native
no-change/privilege/restart and independent forwarding/resource cases as scoped.
Record pending/skipped/failed outcomes separately. Existing historical receipts
provide no uPlot, new browser, hardware or performance support evidence.

M3/M7 must cover Core's `docs/product/base-profile.md` BASE-01–BASE-14 acceptance
IDs. Use fresh LAN/DMZ clients and independent WAN/internal peers to prove DHCP,
DNS/time, automatic NAT, one-way initiation policy, listener isolation, no default
public exposure, collision rejection, private-address WAN compatibility, IPv6
control/bypass behavior, resolver failure and reboot/apply recovery. Missing VLAN
connectivity cannot be counted as successful DMZ isolation.
