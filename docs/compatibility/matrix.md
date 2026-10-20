# Arxwall compatibility and evidence

Updated: 2026-10-10. “Target” means planned qualification, not current support.

| Area | Initial target | Current evidence or gap |
|---|---|---|
| Runtime | OpenBSD 7.9 AMD64, supported errata applied | [Native development Core/CLI composition](../research/M1/startup-2026-10-08.md); complete appliance startup/confinement and M1 acceptance pending |
| Security binding | Base libc caller identity, pledge and unveil | [Scoped native component evidence](../research/M1/native-bindings-2026-10-08.md); complete helper and current-errata release qualification pending |
| PF observation helper | Caller-verified aggregate status after permanent privilege drop | [Scoped PF-only helper evidence](../research/M1/pf-helper-2026-10-08.md); labels and full M1 acceptance pending |
| Labelled PF rule read boundary | Fixed main-labelled scope, validated jailed static worker, caller-verified foreground listener with serialized dispatch and retained interlock | [Native listener](../research/M1/pf-listener-2026-10-10.md), [public cache/API/CLI](../research/M1/pf-rule-observations-2026-10-10.md), [Console](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-rules-2026-10-10.md) and [independent rule composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md) have scoped evidence; installed accounts/services, automated recovery, escaped-worker containment, anchors and durable identity/history pending |
| Unprivileged inventory | OS, interfaces/IP aliases, byte counters, table-zero IPv4/IPv6 routes | [Scoped native inventory evidence](../research/M1/inventory-2026-10-08.md) and native CLI flow; alternate tables, rates, remaining observations and full M1 acceptance pending |
| Observation cache | Serialized collection, immutable generations and honest freshness | [Native lifecycle evidence](../research/M1/cache-2026-10-08.md) plus [CGo composition](../research/M1/startup-2026-10-08.md); [PF aggregate](../research/M1/pf-composition-2026-10-08.md), [rule](../research/M1/pf-rule-observations-2026-10-10.md) and [history](../research/M1/history-management-2026-10-09.md) composition have scoped evidence; performance pending |
| Management API | Backend bearer authentication, loopback JSON and generation-bound pages | [Native API](../research/M1/management-2026-10-08.md), [CLI](../research/M1/startup-2026-10-08.md), [PF rules](../research/M1/pf-rule-observations-2026-10-10.md) and [aggregate PF](../research/M1/pf-composition-2026-10-08.md) have scoped evidence; [independent rule API/CLI/HTML](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md) now recorded; full M1 acceptance pending |
| Runtime updates | Requalify current supported release at milestone/release | 7.9 is the current release observed on 2026-10-08; do not infer support for -current |
| Other architectures | OpenBSD ARM64 after independent qualification | Not claimed |
| Development | Python 3.14.7, Go 1.27.1; macOS ARM64/Linux tool artifacts | Foundation, CGo/pure-Go/race/fuzz/cross-build and host CLI lifecycle checks; host checks do not qualify native support |
| UI | Safari, Firefox, Chromium; keyboard/no-JS; WCAG 2.2 AA target | Exact versions and manual evidence required in M1 |
| Dashboard enhancement (planning, 2026-10-10) | Locally pinned uPlot within the BSD Classic Console; existing OpenBSD 7.9 AMD64 profile | [Roadmap](../milestones/dashboard-roadmap.md) and [DASH acceptance targets](../ui/dashboard-design.md) only; no assets or new qualification. Existing [history composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/history-conformance-2026-10-09.md) and [manual reload receipt](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-htmx-2026-10-10.md) qualify their scoped candidates, not uPlot/CSP execution, lifecycle budgets, all-browser/accessibility, performance or hardware support |
| Gateway | Routed dual-stack AMD64 | Native enforcement and performance pending |
| Bridging | Optional profile | PF SYN-proxy restrictions and forwarding path need qualification |
| WAN | Static and DHCPv4; IPv6 RA/SLAAC/PD profiles | ISP profile unknown; PPPoE and multi-WAN need scoped designs |
| DHCP | Base DHCPv4 and appropriate IPv6 mechanisms | DHCPv6 client/PD is distinct from serving DHCPv6 leases |
| VPN | WireGuard, IKEv2/IPsec | Client platforms, NAT types and throughput pending |
| Application mappings | UPnP IGD, NAT-PMP, PCP | Separate implementation/security decision in M6 |
| DNS | Basic local validating resolver; explicit external forwarding mode | No silent external-policy bypass; DoH limits remain |
| Base setup | Validated WAN/LAN/DMZ, DHCP, DNS/time, NAT and access defaults | BASE acceptance gates in M3/M7; hardware/VLAN assignment required |
| HA | CARP/pfsync profile | L2/provider support, configuration and VPN state boundaries pending |
| IDS/IPS | Later native-qualified implementation | No engine selected; no Linux/FreeBSD backend equivalence claim |
| Reference appliance | Existing AMD64 OPNsense box | CPU/RAM/NICs/fiber speed not yet supplied |

Every accepted result names source revision, OpenBSD/kernel/errata, fixture,
hardware/client versions, enabled features, command receipts, outcome and
limitations. Cross-compilation checks build compatibility only. Native smoke tests
are not performance or production qualification.

The [one-interface traffic packet](../milestones/M1/traffic-dashboard/README.md)
and [ADR 0021](../adr/0021-traffic-chart-enhancement.md) propose a specific uPlot
distribution and selection/arithmetic/lifecycle design. The isolated
[dependency/CSP research](../research/M1/chart-dependency-2026-10-10.md) is synthetic
browser research only; it does not close uPlot integration or the DASH gates.

Source: [OpenBSD releases](https://www.openbsd.org/),
[PF](https://man.openbsd.org/OpenBSD-7.9/pf.conf),
[IPv6 router advertisements](https://man.openbsd.org/OpenBSD-7.9/rad.8).


### Scoped in-memory model (2026-10-20)

[P-M01/1](../milestones/M2/policy-model-v1.md) provides bounded unbound input and
canonical identity. [F-L01/1](../milestones/M2/filter-preview-lowering.md) adds
source-only filter lowering; [F-S01/1](../milestones/M2/source-nat-preview.md) adds
scoped static IPv4 TCP/UDP source-NAT lowering.
[F-P01/1](../milestones/M2/publication-preview.md) adds linked static IPv4 TCP/UDP
publication lowering from required declared listener/topology facts, preserving
ordinary access and refusing earlier overlap. Source checks must name the exact
candidate. No native syntax/state/ports/traffic/resource, observed topology or
listener/exposure, preview endpoint or activation qualification follows.

[P-R01/1](../milestones/M2/policy-change-review.md) compares two supplied policy
Candidates with full changed object snapshots, exact before/after rule positions
and management-path changes. Its independent corpus has 64 accepted reviews,
six unavailable-input refusals and 12 arithmetic boundaries. Two exact 256-KiB
catalogs cover 1824 changes within the 1-MiB source bound. Complete replay,
detached/concurrent reads and bounded fuzz checks require exact candidate-bound
receipts. No current-state no-op, effective exposure, native operation, logging
policy, plan/allow token, activation or full M2 acceptance is established.

[L-P01/1](../milestones/M2/bounded-logging/EDD.md) extends the source compiler with
explicit-deny log selection under a separate profile. Its 32-selector artifact
cap and stock PF decaying threshold do not prove strict kernel rate, CPU/RSS or
runtime logging bounds. Review metadata describes PF_MATCH selection, not final
packet disposition. Existing profiles remain unchanged; allow logging refuses.
Owned sink, metadata-only native reader, installed-generation attribution,
privacy/delivery/pressure qualification and activation remain unavailable. The
[PRD](../milestones/M2/bounded-logging/PRD.md) journal defaults are future targets,
not implemented memory/retention guarantees.
