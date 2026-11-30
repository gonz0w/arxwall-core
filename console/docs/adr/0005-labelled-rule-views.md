# ADR 0005: Labelled rule observations in Access

Status: Proposed with implementation candidate. Date: 2026-10-10.
Related: [browser boundary](0001-browser-boundary.md),
[aggregate PF views](0002-pf-observation-views.md),
[Test Design](../milestones/M1-TDD.md).

Consume Core's public PF rule observations v1 through independent standard-library
DTOs. `/access` retains the aggregate PF view; `/access/rules` reads exactly one
`pf-rules` page. Access subnavigation pins the observed generation when known.
Overview and System consume the optional `pf_rules` summary without a follow-up
read; Overview's rule detail link pins that summary's generation. Older summaries
remain compatible. Aggregate PF and rule collection are independently configured.

Show all six counter totals as canonical uint64 decimal strings in a labelled,
keyboard-scrollable table. Require explicit ordinal, bounded UTF-8 label, scope,
scan/count metadata and successful fact intervals. Preserve ordinal holes and
duplicate labels. Refuse non-increasing ordinals, contradictory absence, malformed
integers and incomplete pages rather than show partial facts. The current native
profile bounds scanned main rows at 4096 and labelled rows at 512. Missing facts
have null scope/scan/count/items; a successful empty result has an empty array
and known scope/count/scan. Unknown additive collection statuses retain an
uncertainty notice, never become ready.

Require page/count agreement and exact response offset/limit for the selected
request. Validate next cursors' canonical resource, generation, next offset and
limit. Read no subsequent page automatically. Expiry removes the table from both
ordinary HTML and the manual HTMX workspace response, with an explicit link to
the current rule observation. Invalid browser selectors are refused before backend
access. Unconfigured rules remain a visible gap independent of aggregate PF.
Authentication, request bounds, backend bearer authority and local script/CSP
restrictions remain the existing browser boundary.

Show section fact and latest-attempt intervals separately. Scope wording excludes
unlabelled policy and nested anchors. These are cumulative totals, not rates, a
complete effective-access map or proof of protection. Rule labels/numbers provide
no identity across reloads. No rule chart, inferred history, policy editing,
native execution, worker recovery, service installation or dependency is added.

Copy only published synthetic examples with source revision, hash and license
provenance. Component tests exercise real public backend HTTP through authenticated
Go HTML, pagination, exact precision, missing/empty/stale/unknown states, escaping,
authority denial and full/fragment parity. The disposable native component run
qualifies those consumers with separate root-refusal and lifecycle probes.
Synthetic browser layout review is separate from real PF-to-browser integration,
independent Conformance, forwarding continuity, hardware budgets and full M1 exit.
