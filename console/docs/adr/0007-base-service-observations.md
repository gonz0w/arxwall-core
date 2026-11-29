# ADR 0007: Passive process observations in System

Status: Implementation candidate for Console #29. Date: 2026-10-10.
Related: [browser boundary](0001-browser-boundary.md),
[Test Design](../milestones/M1-TDD.md),
[reviewed Core contract](https://github.com/gonz0w/arxwall-core/blob/60aff84e2a01012704baa08be0f4529a3689def4/docs/contracts/services-v1.md).

Add `/system/services`, labelled Process observations, beneath System. Read exactly
one authenticated public services v1 response per view through independent Go
DTOs. System subnavigation preserves a known generation; manual HTMX reload and
ordinary HTML share the same workspace. Existing summary shapes remain untouched
and System's collection overview performs no follow-up service read.

Require the fixed host-process-names scope, all twelve sorted accounting names,
explicit non-null bounded integer counts and consistent presence. Reject incomplete
lists, contradictory absence, impossible stopped/zombie sums, aggregate counts
over 16,384, invalid source intervals, inferred health or enablement and selected
generation mismatches. Missing items/count/fact times remain null. Unknown additive
collection statuses remain visibly uncertain. Browser selectors accept only one
literal canonical generation, rejecting encoded aliases and empty separators
before backend access. No native command or service control runs in Console.

Show a semantic exact-value table with observed, stopped and zombie counts,
unknown health and enablement, local host scope and separate latest-attempt/facts
intervals. Matching accounting names establish neither executable identity nor
readiness, protection or configured intent. Optional absence is not an alarm;
remote DNS lies outside this observer. Stale facts are retained and labelled.
Pending, expired, offline and authentication failures remove all rows without
fallback. Older Core's authenticated 404 not_found is an explicit unavailable view.

Use existing project CSS, pinned HTMX/CSP, bounded sessions, same-origin/Host and
CSRF gates. Ordinary links/forms remain available without enhancement. No chart
is added: these discrete counts are not a health score or time series. Component
checks consume pinned synthetic public vectors through actual loopback HTTP and
native compiled consumers. Browser review records exercised appearance, motion,
keyboard and viewport cases separately from all-browser/screen-reader acceptance.
Independent Conformance, native inventory-to-browser composition, functional health,
forwarding, confinement and hardware budgets remain separate M1 gates.
