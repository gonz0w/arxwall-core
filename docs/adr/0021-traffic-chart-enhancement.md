# ADR 0021: bounded one-interface traffic enhancement

Status: Proposed for maintainer review. Date: 2026-10-10.
Related: [implementation packet](../milestones/M1/traffic-dashboard/README.md),
[dependency policy](../engineering/dependency-policy.md),
[dashboard roadmap](../milestones/dashboard-roadmap.md).

## Decision proposed

Enhance the existing public history consumer with local uPlot 1.6.32, selected
upstream release dated 2025-03-14, immutable commit
`e995b061e9fc5476a6d862cd2fb2ebc7452ca012`. This scopes the earlier uPlot selection
to an exact distribution, ordinary Console-only window/interval controls and a
first-party adapter. Acceptance requires the packet's public/native/browser gates.
No product asset is vendored or runtime changed by this decision proposal.

Use the unmodified upstream IIFE minified JS and minified CSS, not an upstream
plugin ecosystem. Retain the upstream MIT copyright/license in Console's
third-party inventory and NOTICE. Product needs no npm/Node/bundler or external
Go module. HTML/CSS, current SVG and exact tables remain the accessible fallback.

| Upstream path at immutable revision | Bytes | SHA-256 |
|---|---|---|
| dist/uPlot.iife.min.js | 51081 | `19c8d4c6ad88929a79f4ae49d6f7161566dfd0ba3d15cc495e974f787eb78f1f` |
| dist/uPlot.min.css | 1857 | `df630c6a8d6f8eeaff264b50f73ce5b114f646ffd9a0bb74f049b0a00135fa04` |
| LICENSE | 1078 | `8f989229699b4fe2f1a0432d0e9edc338a8a911e250e2d1b01ecd770a5f5b1bd` |

Canonical sources: [release](https://github.com/leeoniya/uPlot/releases/tag/1.6.32),
[distribution](https://github.com/leeoniya/uPlot/tree/e995b061e9fc5476a6d862cd2fb2ebc7452ca012/dist),
[license](https://github.com/leeoniya/uPlot/blob/e995b061e9fc5476a6d862cd2fb2ebc7452ca012/LICENSE).
The artifact review/OSV query snapshot and scoped CSP outcomes are recorded in
[dependency research](../research/M1/chart-dependency-2026-10-10.md). This is one
dated review, not security clearance or complete advisory coverage. Refresh
advisory/source review at implementation and release. Pin an upgrade explicitly;
never follow a mutable latest URL during build or runtime.

## Security and correctness consequences

The library receives bounded presentation data after Go public-contract
validation. Exact counters/generations/times stay strings; approximate coordinates
are not evidence. Use explicit disjoint interval paths and containment selection;
generic nearest-value/stepped charts could fabricate continuity. All interaction
has an ordinary authenticated page/detail equivalent. No backend request is made
by the chart, and no native read/mutation authority is added.

Keep the existing strict self-only CSP without inline/eval permissions. If a
distribution/adapter cannot pass executed-browser CSP, leave enhancement disabled
and retain SVG/table while resolving the dependency design through review. This
decision does not approve a security-policy relaxation. Root removal in a
research fixture does not prove HTMX cleanup or browser memory budgets.

## Alternatives and removal

Current SVG/table is the working low-dependency alternative and fallback; it
remains available if the enhancement fails acceptance. uPlot was selected for
bounded time-series enhancement in the existing roadmap proposal. Adding a second
chart engine or third-party plugins would widen review scope without helping
this two-series slice. A product plugin mechanism is outside this decision.

An upgrade/removal PR rechecks immutable assets, source/advisories, hashes/SRI,
licenses, exact arithmetic/interval semantics, current CSP and repeated lifecycle
gates. Remove uPlot scripts/CSS/adapter routes and inventory when withdrawing the
enhancement; preserve the ordinary selections, summary, SVG and source table.
No Core configuration/data migration is required because history v1 is unchanged.
