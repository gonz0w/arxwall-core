# GitHub roadmap index

Live status, priority and dependencies are tracked in the [shared private project](https://github.com/users/gonz0w/projects/1).
This index provides stable links; it is not a second progress checklist.
The [program roadmap](ROADMAP.md) retains capability sequencing; the
[development workflow](../engineering/github-workflow.md) defines triage and acceptance.
Specs, contracts, ADRs, Test Designs and candidate receipts remain in Git.

## Phase gates and milestones

Each repository has matching M0–M9 milestones. They have no due dates.
Close a phase only after explicit review of the complete advertised evidence.
A completed component does not qualify the entire firewall.

| Phase | Core acceptance gate | Core milestone | Console milestone | Conformance milestone |
|---|---|---|---|---|
| M0 Foundation | [Gate](https://github.com/gonz0w/arxwall-core/issues/24) | [Core](https://github.com/gonz0w/arxwall-core/milestone/1) | [Console](https://github.com/gonz0w/arxwall-console/milestone/1) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/1) |
| M1 Observation | [Gate](https://github.com/gonz0w/arxwall-core/issues/2) | [Core](https://github.com/gonz0w/arxwall-core/milestone/2) | [Console](https://github.com/gonz0w/arxwall-console/milestone/2) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/2) |
| M2 Safe policy | [Gate](https://github.com/gonz0w/arxwall-core/issues/25) | [Core](https://github.com/gonz0w/arxwall-core/milestone/3) | [Console](https://github.com/gonz0w/arxwall-console/milestone/3) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/3) |
| M3 Networks and DNS | [Gate](https://github.com/gonz0w/arxwall-core/issues/26) | [Core](https://github.com/gonz0w/arxwall-core/milestone/4) | [Console](https://github.com/gonz0w/arxwall-console/milestone/4) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/4) |
| M4 VPN | [Gate](https://github.com/gonz0w/arxwall-core/issues/27) | [Core](https://github.com/gonz0w/arxwall-core/milestone/5) | [Console](https://github.com/gonz0w/arxwall-console/milestone/5) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/5) |
| M5 Native capabilities | [Gate](https://github.com/gonz0w/arxwall-core/issues/28) | [Core](https://github.com/gonz0w/arxwall-core/milestone/6) | [Console](https://github.com/gonz0w/arxwall-console/milestone/6) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/6) |
| M6 Application mappings | [Gate](https://github.com/gonz0w/arxwall-core/issues/29) | [Core](https://github.com/gonz0w/arxwall-core/milestone/7) | [Console](https://github.com/gonz0w/arxwall-console/milestone/7) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/7) |
| M7 Public appliance release | [Gate](https://github.com/gonz0w/arxwall-core/issues/30) | [Core](https://github.com/gonz0w/arxwall-core/milestone/8) | [Console](https://github.com/gonz0w/arxwall-console/milestone/8) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/8) |
| M8 IDS and IPS | [Gate](https://github.com/gonz0w/arxwall-core/issues/31) | [Core](https://github.com/gonz0w/arxwall-core/milestone/9) | [Console](https://github.com/gonz0w/arxwall-console/milestone/9) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/9) |
| M9 Integrations | [Gate](https://github.com/gonz0w/arxwall-core/issues/32) | [Core](https://github.com/gonz0w/arxwall-core/milestone/10) | [Console](https://github.com/gonz0w/arxwall-console/milestone/10) | [Conformance](https://github.com/gonz0w/arxwall-conformance/milestone/10) |

## Scoped work

Original M1 trackers are retained. Completed components link their merged PRs
and scoped receipts; outstanding native/browser/resource and phase gates remain
separate. These links were indexed on 2026-10-10; consult GitHub for current state.

### M0 Foundation

- Core: [M0: Foundation acceptance gate](https://github.com/gonz0w/arxwall-core/issues/24)
- Core: [M0: establish the core development foundation](https://github.com/gonz0w/arxwall-core/issues/33)
- Console: [M0: establish the console development foundation](https://github.com/gonz0w/arxwall-console/issues/9)
- Conformance: [M0: establish the conformance development foundation](https://github.com/gonz0w/arxwall-conformance/issues/9)

### M1 Observation

- Core: [M1: qualify native observation and the read-only management boundary](https://github.com/gonz0w/arxwall-core/issues/2)
- Core: [M1: read unprivileged OpenBSD inventory](https://github.com/gonz0w/arxwall-core/issues/34)
- Core: [M1: cache immutable observation generations](https://github.com/gonz0w/arxwall-core/issues/35)
- Core: [M1: expose authenticated read API and CLI](https://github.com/gonz0w/arxwall-core/issues/36)
- Core: [M1: compose aggregate PF observations](https://github.com/gonz0w/arxwall-core/issues/37)
- Core: [M1: expose exact counter history](https://github.com/gonz0w/arxwall-core/issues/38)
- Core: [M1: compose labelled main-ruleset counters](https://github.com/gonz0w/arxwall-core/issues/39)
- Core: [M1: review the one-interface traffic dashboard packet](https://github.com/gonz0w/arxwall-core/issues/40)
- Core: [M1: adopt issue-driven roadmap and contributor tracking](https://github.com/gonz0w/arxwall-core/issues/41)
- Core: [M1: define and expose allowlisted base-service observations](https://github.com/gonz0w/arxwall-core/issues/42)
- Core: [M1: complete native failure and collector resource coverage](https://github.com/gonz0w/arxwall-core/issues/43)
- Console: [M1: build the read-only BSD Classic console](https://github.com/gonz0w/arxwall-console/issues/2)
- Console: [M1: deliver authenticated full-page read views](https://github.com/gonz0w/arxwall-console/issues/10)
- Console: [M1: render exact history tables and SVG intervals](https://github.com/gonz0w/arxwall-console/issues/11)
- Console: [M1: add pinned manual HTMX read reload](https://github.com/gonz0w/arxwall-console/issues/12)
- Console: [M1: show exact labelled rule pages](https://github.com/gonz0w/arxwall-console/issues/13)
- Console: [M1: add pinned traffic windows and exact interval summaries](https://github.com/gonz0w/arxwall-console/issues/14)
- Console: [M1: resolve chart CSP baseline and browser compatibility](https://github.com/gonz0w/arxwall-console/issues/15)
- Console: [M1: integrate bounded local traffic chart enhancement](https://github.com/gonz0w/arxwall-console/issues/16)
- Console: [M1: complete browser and accessibility acceptance](https://github.com/gonz0w/arxwall-console/issues/17)
- Conformance: [M1: implement independent read-only and native no-change acceptance](https://github.com/gonz0w/arxwall-conformance/issues/2)
- Conformance: [M1: independently compose public read views](https://github.com/gonz0w/arxwall-conformance/issues/10)
- Conformance: [M1: independently verify history and SVG evidence](https://github.com/gonz0w/arxwall-conformance/issues/11)
- Conformance: [M1: independently qualify aggregate PF composition](https://github.com/gonz0w/arxwall-conformance/issues/12)
- Conformance: [M1: independently verify local scripts and fragments](https://github.com/gonz0w/arxwall-conformance/issues/13)
- Conformance: [M1: independently qualify labelled rule composition](https://github.com/gonz0w/arxwall-conformance/issues/14)
- Conformance: [M1: independently verify native inventory and induced history gaps](https://github.com/gonz0w/arxwall-conformance/issues/15)
- Conformance: [M1: qualify dual-stack forwarding through management failures](https://github.com/gonz0w/arxwall-conformance/issues/16)
- Conformance: [M1: qualify helper denial and concurrent read pressure](https://github.com/gonz0w/arxwall-conformance/issues/17)
- Conformance: [M1: measure declared small and stress resource profiles](https://github.com/gonz0w/arxwall-conformance/issues/18)
- Conformance: [M1: independently qualify traffic selection and chart data](https://github.com/gonz0w/arxwall-conformance/issues/19)

### M2 Safe policy

- Core: [M2: Safe policy acceptance gate](https://github.com/gonz0w/arxwall-core/issues/25)
- Core: [M2: review typed policy and transaction contracts](https://github.com/gonz0w/arxwall-core/issues/44)
- Core: [M2: implement independent timed recovery](https://github.com/gonz0w/arxwall-core/issues/45)
- Core: [M2: compile typed PF and NAT policies](https://github.com/gonz0w/arxwall-core/issues/46)
- Core: [M2: implement reviewed apply and explicit confirmation](https://github.com/gonz0w/arxwall-core/issues/47)
- Console: [M2: build exposure review apply confirmation and recovery views](https://github.com/gonz0w/arxwall-console/issues/18)
- Conformance: [M2: independently qualify safe policy](https://github.com/gonz0w/arxwall-conformance/issues/20)

### M3 Networks and DNS

- Core: [M3: Networks and DNS acceptance gate](https://github.com/gonz0w/arxwall-core/issues/26)
- Core: [M3: validate WAN LAN DMZ and network assignments](https://github.com/gonz0w/arxwall-core/issues/48)
- Core: [M3: provide scoped base DHCPv4](https://github.com/gonz0w/arxwall-core/issues/49)
- Core: [M3: provide validating DNS and internal time services](https://github.com/gonz0w/arxwall-core/issues/50)
- Core: [M3: qualify scoped IPv6 addressing and control profiles](https://github.com/gonz0w/arxwall-core/issues/51)
- Core: [M3: implement the validated basic gateway profile](https://github.com/gonz0w/arxwall-core/issues/52)
- Console: [M3: build network DHCP DNS and base-profile workflows](https://github.com/gonz0w/arxwall-console/issues/19)
- Conformance: [M3: independently qualify networks and dns](https://github.com/gonz0w/arxwall-conformance/issues/21)

### M4 VPN

- Core: [M4: VPN acceptance gate](https://github.com/gonz0w/arxwall-core/issues/27)
- Core: [M4: review VPN identity and key lifecycle](https://github.com/gonz0w/arxwall-core/issues/53)
- Core: [M4: implement qualified WireGuard user and site profiles](https://github.com/gonz0w/arxwall-core/issues/54)
- Core: [M4: implement qualified IKEv2 and IPsec profiles](https://github.com/gonz0w/arxwall-core/issues/55)
- Console: [M4: build qualified user and site VPN workflows](https://github.com/gonz0w/arxwall-console/issues/20)
- Conformance: [M4: independently qualify vpn](https://github.com/gonz0w/arxwall-conformance/issues/22)

### M5 Native capabilities

- Core: [M5: Native capabilities acceptance gate](https://github.com/gonz0w/arxwall-core/issues/28)
- Core: [M5: expose bounded connection event and rule history](https://github.com/gonz0w/arxwall-core/issues/56)
- Core: [M5: expose reviewed system and service history](https://github.com/gonz0w/arxwall-core/issues/57)
- Core: [M5: qualify queues routing domains and routing profiles](https://github.com/gonz0w/arxwall-core/issues/58)
- Core: [M5: qualify CARP and pfsync profiles](https://github.com/gonz0w/arxwall-core/issues/59)
- Core: [M5: review optional relayd and service publishing](https://github.com/gonz0w/arxwall-core/issues/60)
- Console: [M5: build connection event system and native capability views](https://github.com/gonz0w/arxwall-console/issues/21)
- Console: [M5: compare bounded interface traffic and orient Overview](https://github.com/gonz0w/arxwall-console/issues/26)
- Conformance: [M5: independently qualify native capabilities](https://github.com/gonz0w/arxwall-conformance/issues/23)

### M6 Application mappings

- Core: [M6: Application mappings acceptance gate](https://github.com/gonz0w/arxwall-core/issues/29)
- Core: [M6: review application mapping protocols and implementation](https://github.com/gonz0w/arxwall-core/issues/61)
- Core: [M6: implement bounded authorized application mappings](https://github.com/gonz0w/arxwall-core/issues/62)
- Console: [M6: build explicit application mapping consent audit and revoke](https://github.com/gonz0w/arxwall-console/issues/22)
- Conformance: [M6: independently qualify application mappings](https://github.com/gonz0w/arxwall-conformance/issues/24)

### M7 Public appliance release

- Core: [M7: Public appliance release acceptance gate](https://github.com/gonz0w/arxwall-core/issues/30)
- Core: [M7: package auditable OpenBSD appliance startup](https://github.com/gonz0w/arxwall-core/issues/63)
- Core: [M7: deliver unique-credential guided first setup](https://github.com/gonz0w/arxwall-core/issues/64)
- Core: [M7: qualify backups updates and native recovery](https://github.com/gonz0w/arxwall-core/issues/65)
- Core: [M7: qualify reference hardware and staged migration](https://github.com/gonz0w/arxwall-core/issues/66)
- Core: [M7: prepare deliberate public release and contributor safety](https://github.com/gonz0w/arxwall-core/issues/67)
- Console: [M7: qualify setup update backup and recovery interaction](https://github.com/gonz0w/arxwall-console/issues/23)
- Conformance: [M7: independently qualify public appliance release](https://github.com/gonz0w/arxwall-conformance/issues/25)

### M8 IDS and IPS

- Core: [M8: IDS and IPS acceptance gate](https://github.com/gonz0w/arxwall-core/issues/31)
- Core: [M8: review native IDS and IPS candidates](https://github.com/gonz0w/arxwall-core/issues/68)
- Core: [M8: integrate qualified detection and prevention](https://github.com/gonz0w/arxwall-core/issues/69)
- Console: [M8: build qualified detection and prevention visibility](https://github.com/gonz0w/arxwall-console/issues/24)
- Conformance: [M8: independently qualify ids and ips](https://github.com/gonz0w/arxwall-conformance/issues/26)

### M9 Integrations

- Core: [M9: Integrations acceptance gate](https://github.com/gonz0w/arxwall-core/issues/32)
- Core: [M9: review optional NAS FWS and DNS integrations](https://github.com/gonz0w/arxwall-core/issues/70)
- Core: [M9: review optional external applications and policy feeds](https://github.com/gonz0w/arxwall-core/issues/71)
- Console: [M9: show optional integration authority and failure state](https://github.com/gonz0w/arxwall-console/issues/25)
- Conformance: [M9: independently qualify integrations](https://github.com/gonz0w/arxwall-conformance/issues/27)
