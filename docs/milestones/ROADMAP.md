# Arxwall development roadmap

Status: Capability sequencing; live tracking in GitHub. Owner: Cam.
Sequencing date: 2026-10-08. Tracking migration: 2026-10-10.
Milestones are capability gates, not delivery-date promises. Later milestones get
their own detailed PRD, EDD and Test Design before behavior implementation.

For the 0.1 beta, follow [Core #30](https://github.com/gonz0w/arxwall-core/issues/30)
and the `0.1 beta order` field on the [shared project](https://github.com/users/gonz0w/projects/1).
Keep security fixes first. Deliver the [M3 gateway setup](M3/PRD.md) and
M2 management workflows before extended testing. Independent recovery
remains a prerequisite for activation. M7 installation, isolated testing
and physical qualification remain separate gates.

| Milestone | Outcome | Exit evidence |
|---|---|---|
| M0 Foundation | Repo conventions, specification, pinned tools, CI and contributor workflow | Local/CI foundation gates and open design PRs |
| M1 Observation | Native read-only inventory, authenticated console/CLI, health and traffic counters | Native no-change/security tests and UI acceptance |
| M2 Safe policy | Typed zone/service policy, PF/NAT compiler, exposure preview, independent timed recovery | Dual-stack traffic matrix, crash/lockout/state/boot recovery |
| M3 Networks and DNS | Basic WAN/LAN/DMZ profile, DHCP/DNS/time/NAT defaults, interfaces/VLANs/routes and IPv6 profiles | BASE-01–BASE-13, address lifecycle, resolver limits and network rollback |
| M4 VPN | WireGuard and IKEv2/IPsec, users/sites, NAT traversal and post-tunnel policies | Independent clients, NAT topologies, key rotation and isolation |
| M5 Native capabilities | Bounded flow/log history, queues, routing domains, CARP/pfsync, optional relayd and routing profiles | Named profile tests, throughput/pressure, failover and visibility limits |
| M6 Application mappings | Controlled UPnP IGD/NAT-PMP/PCP with reviewed implementation | Unauthorized target/port tests, spoofing, quotas, expiry, restart and revoke |
| M7 Public appliance release | Guided first setup, installer, backup/update/recovery, hardware matrix and staged OPNsense migration | BASE-01–BASE-14 and exact release candidate/native-appliance acceptance |
| M8 IDS and IPS | Separately reviewed native-compatible detection/prevention engine | Detection fixtures, false-positive handling, throughput and failure policy |
| M9 Integrations | Select NAS/FWS/DNS integrations and narrowly reviewed external applications | Failure isolation, permissions, upgrade/removal and provenance |

## M9 optional Aervium edge provider

Use the [pinned provider management standard](../providers/README.md) for
this study. The local snapshot includes the schema and synthetic exchanges.

[Integration research #70](https://github.com/gonz0w/arxwall-core/issues/70)
coordinates with [Aervium M3](https://github.com/gonz0w/aervium-core/issues/122).
Aervium owns tenant networking, IPAM, routes and security-group intent. Arxwall
retains commissioned edge policy, operator authorization and timed recovery.

Evaluate strict versioned JSON over HTTPS with mutual TLS for discovery,
observation and generation-bound preview of one IPv4 TCP flow between enrolled
endpoints. Refuse ambiguous or overlapping scopes, stale boot or topology,
missing recovery and conflicts with local policy. Verify unchanged enforcement
during preview, controller loss and removal. Review shared schema and independent
native test cases before any adapter implementation.

No direct PF input, activation or new listener is admitted. Preserve the
[M2 policy gate](https://github.com/gonz0w/arxwall-core/issues/25),
[M3 network evidence](https://github.com/gonz0w/arxwall-core/issues/48),
independent recovery and 0.1 beta order. Standalone operation requires no cloud.

## Live work tracking

The [shared project](https://github.com/users/gonz0w/projects/1) and
[GitHub roadmap index](github-roadmap-index.md) own task status, priority and
dependencies across the three repositories. The
[development workflow](../engineering/github-workflow.md) defines pickup, review
and acceptance. This document retains capability order and design constraints;
it is not a second progress checklist.

## First development sequence

M1 starts with native output/privilege/sandbox research on a disposable OpenBSD
7.9 AMD64 VM. Capture synthetic/disposable fixture outputs, implement parsers and
bounded collectors, then define the management service and CLI before the console.
Conformance asserts the agreed contract independently. Full-page HTML comes before
HTMX fragments/charts. M1 contains no host or firewall mutation.

M2 begins with the recovery journal/supervisor design and its failure tests before
network mutation endpoints. The [M2 proposal packet](M2/README.md) defines
the review scope, public models and blocking native-boundary decisions. Interface and daemon changes extend that transaction
in M3; they do not reuse PF reload evidence as proof of whole-system rollback.

## Dashboard planning

The [dashboard roadmap](dashboard-roadmap.md) and
[design/acceptance targets](../ui/dashboard-design.md) select uPlot for future
time-series enhancement within the BSD Classic interface. Start with one
interface's existing public history, exact table and full-page/no-JS equivalent.
Comparison, rule attribution, policy/exposure, flow/log, VPN and recovery views
depend on their owning milestone's public contracts and qualification.
The roadmap introduces no runtime capability. Review each scoped PRD/EDD/Test
Design and applicable ADR before implementation; GitHub tracks its delivery and
acceptance separately.

The [slice A implementation packet](M1/traffic-dashboard/README.md) defines
the reviewed asset pin, one-interface window/interval controls, honest aggregation
and browser/native acceptance gates. The
[M1 acceptance tracker](https://github.com/gonz0w/arxwall-core/issues/2) owns
remaining work and links scoped Core/Console/independent evidence. Attribution,
policy identity and domain history retain their owning design boundaries.

## Basic setup acceptance

The [basic gateway defaults](../product/base-profile.md) are a required release
workflow. M3 qualifies the profile services and policies; M7 packages guided setup
and unique credential/certificate initialization. Use the BASE acceptance IDs in
those milestone packets. M1 remains read-only and does not enable the profile.

## Release and migration sequence

Keep OPNsense, TrueNAS SCALE and Proxmox in service during development. Use an
isolated VM network, then a disconnected spare appliance/boot medium, then a lab
segment. Record existing configuration and restore procedure before any cutover.
Do not migrate storage, compute and the live gateway simultaneously.

A public beta may expose only qualified profiles. Mapping protocols remain a
required product goal; missing ones must appear explicitly in release scope.
IDS/IPS can follow the initial native firewall release. Public repository
publication is a separate deliberate action after private-file/provenance review.

## Suite service reuse

At milestone entry, check existing Suite services and planned capabilities before
building a parallel implementation. Prefer qualified reuse. Record any gap, local
fallback and recovery test in the owning issue. Preserve standalone operation and
all native gates.

- [#70](https://github.com/gonz0w/arxwall-core/issues/70) Prefer Nomvium for private DNS and Bootweave for installation. Arxwall retains perimeter enforcement and local recovery. For Aervium VPC (gonz0w/aervium-core#122), preview one commissioned IPv4 TCP flow. Refuse stale policy and preserve enforcement during controller loss. No automatic PF, NAT or route change.
