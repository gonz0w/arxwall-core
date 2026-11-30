# Console architecture

Console is an unprivileged Go-rendered HTML client of Core's authenticated,
versioned management contract. It has no native helper access, shell execution,
configuration file authority or direct OpenBSD privileges. Browser and Core
credentials are distinct boundaries. Core authorizes every read/refresh/change.

M1 builds full-page observation workflows before locally served pinned HTMX
fragments and server-rendered SVG charts. Use project-owned CSS and the NAS/FWS
BSD Classic baseline. All views preserve timestamps, stale/partial statuses and
gaps; chart data has an accessible textual/table equivalent. No SPA/UI kit/CDN.

Top-level navigation: Overview, Networks, Access, VPN, Traffic, System. M1 supplies
read views and clearly unavailable later actions; it never implies mutation or
IDS/IPS capability. Mock fixtures are visibly labeled and cannot imply native data.
The Core M1 EDD owns public read operation scope; exact wire vectors must precede
consumer implementation. Public HTTPS/access roles get a separate later design.

The M3/M7 basic gateway experience supplies validated WAN/LAN/DMZ, DHCP, DNS/time,
outbound NAT and a clear access matrix through Core's shared profile contract.
Guided setup requires interface/VLAN roles, collision detection, unique credential
initialization and a recovery review; manual/CLI setup remains available. No plugin
assembly is required for ordinary connectivity. M1 still has no setup/apply action.

## Dashboard integration planning

Core owns the [dashboard roadmap](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/dashboard-roadmap.md)
and [design/acceptance targets](https://github.com/gonz0w/arxwall-core/blob/main/docs/ui/dashboard-design.md).
uPlot is selected for future bounded time-series enhancement; current SVG and
manual HTMX reload remain unchanged. Start with existing single-interface history,
full-page HTML, exact-value tables and keyboard forms/links. Console's Go client
independently validates/aggregates public contracts; browser interaction grants
no Core or native authority. No private rule-worker evidence is a public feature.

Approve the scoped PRD/EDD/Test Design and applicable dependency/integration ADR
before implementation. Plan pinned local JS/CSS with MIT notices and provenance,
project CSS theme mapping and a small adapter with bounded initialization/resize
and complete cleanup before workspace swaps. Qualify current self-only CSP
(including dynamic styles), session/Host/Origin/CSRF protections, no-JS parity,
real-browser lifecycle and performance budgets. Do not add inline/eval permission,
a runtime CDN, Node requirement, second chart engine, framework or shared package.
Conformance remains an independent public consumer; its HTTP assertions do not
qualify executed chart interactions, focus, themes or cleanup.
