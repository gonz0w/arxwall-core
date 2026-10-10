# One-interface traffic dashboard implementation packet

Status: Proposed for maintainer review. Owner: Cam. Date: 2026-10-10.
Related: [dashboard roadmap](../../dashboard-roadmap.md),
[dashboard design](../../../ui/dashboard-design.md),
[M1 requirements](../PRD.md), and [dependency decision](../../../adr/0021-traffic-chart-enhancement.md).

Read [PRD](PRD.md), [EDD](EDD.md) and [Test Design](TDD.md). This packet makes
slice A concrete: one interface, two interval-rate series, exact HTML evidence,
ordinary window/interval selection and manual reload. It changes no runtime
behavior. Merge/review of this packet is the implementation decision; until then
its routes, asset pin and budgets remain proposed. Approval does not establish
browser, native, accessibility, resource or appliance qualification.

The current candidates already expose interface history and labelled PF rules.
Independent [rule composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md)
qualifies its named read-only candidate set. Rules are cumulative main-ruleset
snapshots, without durable policy identity or rule history. They do not supply
traffic attribution or replace this packet's history contract.

## Implementation sequence after review

1. Console adds bounded window/interval selection, exact duration-weighted
   summaries and no-JS SVG/table parity; independently tested public vectors.
2. Console vendors the reviewed distribution with license, hash/SRI inventory
   and a project-owned adapter. Qualify interval paths, strict CSP and cleanup in
   actual browsers before enabling the enhancement.
3. Conformance independently checks public history to HTML and non-executable
   chart data, selectors/errors, reload and restart. Record identified native
   candidates; execute separate browser/security/accessibility/resource gates.

Each increment has a signed/DCO PR and its own evidence. No native collector,
backend selector, automatic refresh, policy mutation or persistent service is
introduced. Complete M1 forwarding, base-service observations, resource and UI
acceptance remain separately open.

[Dependency research](../../../research/M1/chart-dependency-2026-10-10.md) records
the immutable upstream distribution and an isolated synthetic CSP experiment.
This research is not Console integration or acceptance. In particular, browser
baseline violations must be distinguished and fully recorded before a CSP pass.
