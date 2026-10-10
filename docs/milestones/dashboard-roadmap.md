# Arxwall dashboard roadmap

Status: Proposed planning only. Owner: Cam. Date: 2026-10-10.
Canonical owner: Core. Related: [program roadmap](ROADMAP.md),
[dashboard design and acceptance targets](../ui/dashboard-design.md),
[BSD Classic baseline](../ui/baseline.md), and [M1 packet](M1/README.md).

This proposal selects uPlot for enhanced time-series charts. It installs nothing,
changes no runtime behavior and grants no new support status. Current Console
traffic uses bounded server-generated SVG and exact-value tables. Implementation
requires a maintainer-approved scoped PRD, EDD, Test Design and applicable ADR.
The [slice A packet](M1/traffic-dashboard/README.md) now supplies concrete proposed
selection, arithmetic, asset and acceptance decisions, reviewed in
[Core PR23](https://github.com/gonz0w/arxwall-core/pull/23). Implementation and
remaining CSP/browser/native acceptance are tracked in the
[GitHub roadmap index](github-roadmap-index.md).

Arxwall targets OpenBSD, initially 7.9 AMD64. macOS/Linux development checks and
cross-builds do not qualify a firewall appliance. Core owns product requirements,
public contracts, native collection, validation, authorization and recovery.
Console owns unprivileged public-contract consumption and browser presentation.
Conformance owns independent public and native acceptance, without Core imports.
Use the same visual conventions as Horvium NAS, DNS and Aervium through each
project's own CSS and documentation; no shared package, database or service is
required. Arxwall navigation remains Overview, Networks, Access, VPN, Traffic,
System, organized around firewall operation rather than NAS resources.

## Operator dashboard set

Each view starts with a short factual summary, selected resource/time scope,
evidence generation, freshness and coverage. The question determines the visual,
supporting table and next detail. Later capabilities remain clearly unavailable.

| View and operator question | Main evidence and visual | Useful detail and deliberate action | Delivery boundary |
|---|---|---|---|
| Overview: which observations need attention before I trust this view? | Section fact/attempt status and timestamps, OS identity, observed inventory counts and aggregate PF facts; compact HTML status table, followed by qualified traffic small multiples later | Open the same generation's Networks, Traffic, Access or System evidence; explicit Reload view or Request collection | M1 facts available; trend cards require slice B; no protection score or inferred uplink health |
| Traffic / selected interface: when did observed receive/send rates change, and which intervals support that conclusion? | Exact history totals/deltas/elapsed time, receive/send interval means and visible discontinuities; uPlot interval rendering above the exact table | Select an interval and inspect its source generations, separate counter/identity intervals and continuity reason; existing current-history link retains interface | Slice A, first build; no flow, host, application or rule attribution |
| Traffic / interface comparison: which observed interfaces account for a change in this time window? | Aligned small multiples and HTML ranked comparable byte deltas, with a separate resource palette and coverage per interface | Open interface history with the same generation/time selection; inspect addresses and routing context where the contract supports identity | Slice B; bounded multi-read composition and common coverage need review; summed interface traffic is not unique gateway traffic |
| Networks: what addressing and routes were actually observed for this resource? | Interface/address inventory, separate raw-counter evidence, table-zero IPv4/IPv6 routes and independent family completeness; semantic tables, bounded relationship SVG only when unambiguous | Inspect interface clues and numeric route details at the selected generation; no-JS navigation preserves evidence | M1 inventory available; role/VLAN policy assignment, route history and reachability require M3 evidence |
| Access: what PF facts can I inspect now, and later why was a connection allowed or blocked? | Aggregate enabled/state-count facts plus labelled main-ruleset cumulative counters, with separate collection/freshness/scope | Inspect generation-pinned rule pages with duplicate labels identified by ordinal. Later inspect qualified policy/NAT and exact event before an approved policy review | Scoped M1 rule composition delivered; stable policy identity/exposure M2 and flow/log evidence M5 remain open |
| VPN: which qualified tunnel/user/site observation needs inspection? | Later tunnel state, handshake/traffic intervals and peer context; aligned traffic series plus HTML status, without keys or config dumps | Qualified peer/tunnel details and existing authorized M4 workflows when delivered | Deferred to M4 contracts/native tests; no present tunnel-health claim |
| System / changes: is the evidence pipeline usable, and later what change/recovery state was recorded? | Today collection status, fresh versus retained facts and generation metadata. Later discrete approved audit/apply/confirmation/recovery events, with HTML chronology or bounded SVG | Today inspect status and explicitly request collection. Later review exact change and independent recovery records through authorized workflows | M1 collection facts available; service/CPU/memory history absent; change/recovery records depend on M2 onward |

Do not replace observation status with an enforcement-success claim. PF enabled
and a state count cannot prove intended policy, exposure, packet delivery or
resilience. Route presence cannot prove reachability. Interface totals cannot
identify a person/application or measure link utilization without qualified
capacity and forwarding evidence. No forecast, recovery guarantee or hardware
performance claim follows from these dashboards.

## Public evidence inventory, as inspected on 2026-10-10

The [management contract](../contracts/management-v1.md) and
[history contract](../contracts/history-v1.md) own exact wire semantics. Capability
flags describe implemented transport; runtime availability comes from section
statuses. Each receipt qualifies its named candidate, not all later revisions.

| Evidence | Public availability today | Qualified evidence and remaining boundary |
|---|---|---|
| Status/current metadata, OS, interfaces/addresses, raw byte totals, table-zero routes | Authenticated bounded management reads, generation-bound pages and explicit errors | [Native Core/CLI startup](../research/M1/startup-2026-10-08.md) and [independent read composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/read-composition-2026-10-08.md); separate collection intervals, incomplete lists and alternate tables remain explicit |
| Per-interface cached history | Required interface, optional exact generation; at most 360 source frames within one hour; exact decimal strings, identity clues, deltas and explicit gaps | [Native history transport](../research/M1/history-management-2026-10-09.md), [independent history](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/history-conformance-2026-10-09.md), and [paired reload composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/htmx-conformance-2026-10-10.md); bounded in-memory history, no arbitrary historical-range query or durable archive |
| Aggregate PF enabled/state count | Public only with explicitly attached aggregate helper; unsupported/unconfigured/failed/stale states distinct | [Independent PF composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/pf-conformance-2026-10-10.md); no public aggregate PF history, connection inventory or policy semantics |
| Labelled main-ruleset counters | Public cache/API/CLI and Console Access subview when explicitly attached; exact six counter strings, separate scope/times and bounded pinned pages | [Core public evidence](../research/M1/pf-rule-observations-2026-10-10.md), [Console component](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-rules-2026-10-10.md) and [independent rule composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md); no anchor coverage, stable policy identity, history, rates or traffic attribution |
| Browser full-page views, exact tables, bounded SVG and manual local HTMX reload | Existing Console presentation and public HTTP/fragment composition | [Console reload receipt](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-htmx-2026-10-10.md) records scoped synthetic browser review; no executed uPlot, automatic polling, complete browser/accessibility or chart resource-budget qualification |
| Flows, blocked logs, NAT/policy exposure, change audit, VPN, base-service health, CPU/memory/load history, DNS/DHCP behavior, HA and IDS/IPS | Absent from qualified current public read contracts | Require relevant M2–M5/M8 PRD/EDD/Test Design, public contracts and native evidence; neither private reads nor product requirements make them available |

Current Reload view re-reads selected evidence; Request collection is a separate
authenticated read-only collection workflow. Neither applies configuration. M1
offers no mutation action. Later dashboards link only to delivered authorized
review/confirm/revoke workflows; a chart click never changes firewall authority.

## Build pickup sequence

| Slice | Smallest coherent deliverable | Dependencies and exit gate |
|---|---|---|
| A: one interface history | Enhance existing Traffic history with locally pinned uPlot receive/send interval means, factual summary, HTML interval selection/reset and exact source table; keep full-page/no-JS SVG equivalent | Approved M1 slice PRD/EDD/Test Design, Console dependency/integration ADR and license/hash inventory. Reuse history v1; no new collector or public API. Pass DASH-001–DASH-013 targets below as applicable, including actual strict-CSP browser and repeated-swap checks |
| B: compare and orient | Bounded selected-interface small multiples, comparable-period summaries and Overview links into the same evidence; synchronized cursors only for common time scope | Slice A acceptance, approved Go query/admission/fan-out budgets, immutable same-generation composition and explicit incomplete/overlapping coverage. Any stronger identity or bulk transport needs a Core contract ADR and independent vectors first |
| C: explain access | Public labelled-rule snapshot detail delivered at scoped candidates; rule history, policy/exposure and event correlation remain subsequent work | Native public/Console/independent composition now recorded. Ordinals/labels are snapshot clues, not durable rule identity. M2 owns policy/NAT/change safety; M5 owns bounded flow/log history and drop/retention evidence |
| D: domain workflows | Qualified VPN, service/network and recovery views with measured domain-specific series and events | M3/M4/M5 and M2 recovery packets and authorized workflows respectively; no inferred tunnel/service health or recovery success |
| E: advertised acceptance | Candidate-specific integrated browser, native, resource and release qualification | Identified Core/Console/Conformance revisions, actual OpenBSD profile and independent IPv4/IPv6 forwarding/no-change evidence; M7 hardware/release qualification remains separate |

Slice A is the recommended first pickup: two series for one explicitly selected
interface over the retained window at one evidence generation. Begin with
full-page semantics and exact interval parity, then enhance interactions and HTMX
lifecycle. Automatic movement is outside this first slice. No range selector is
sent to today's history API: it returns its existing bounded window, and Go may
validate/filter within that evidence for a future Console view. New Console form
fields/URL persistence need the approved slice design; this proposal defines no
new routes, flags, configuration schemas or package names.

The [design](../ui/dashboard-design.md) defines proposed payload, series/point,
retention, cadence, memory and interaction budgets, requirement/test IDs and
acceptance responsibilities. Apply existing foundation gates to documentation;
future implementation adds the appropriate race/fuzz/contract/native/browser
gates. Missing evidence stays pending in the compatibility matrix.

## Decisions for scoped implementation review

- Select an exact uPlot release/distribution, hashes, notices, update/removal
  procedure and license inventory. Library selection is settled; version and
  integration acceptance remain open.
- Prove uPlot initialization/resize under the current strict CSP, including any
  library use of dynamic style attributes. Do not relax CSP with inline/eval
  permissions; keep the existing SVG/table presentation if compliant enhancement
  cannot be qualified.
- Approve Console-only interval selection and full-page persistence semantics
  without extending history v1 selectors; define behavior when part of a window
  has expired. Longer/durable history needs a separate Core design.
- Approve comparison resource identity, fan-out cap and overlapping-interface
  presentation. Decide whether comparable evidence suffices or a new public
  composition contract is required before slice B.
- Confirm target browser versions, reference client hardware, palette contrast
  and budget measurement protocol. Existing synthetic browser and native HTTP
  receipts cannot close these targets.
- Keep scoped public rule snapshots separate from future durable identity,
  history and event/audit qualification before enabling attribution or mutation links.
