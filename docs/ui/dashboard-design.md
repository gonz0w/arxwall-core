# BSD Classic dashboard design and acceptance targets

Status: Proposed planning only. Owner: Cam. Date: 2026-10-10.
Related: [dashboard roadmap](../milestones/dashboard-roadmap.md),
[UI baseline](baseline.md), [M1 PRD](../milestones/M1/PRD.md),
[M1 EDD](../milestones/M1/EDD.md), [M1 Test Design](../milestones/M1/TDD.md),
[dependency policy](../engineering/dependency-policy.md), and
[compatibility matrix](../compatibility/matrix.md).

Core is the canonical design owner. Console implements a public-contract client;
Conformance supplies independent acceptance. These are proposed requirements and
test targets, not accepted implementation specifications or passing evidence.
Approve a scoped PRD/EDD/Test Design and applicable dependency/contract ADR before
implementing each slice. Existing M1 read-only/security/collection boundaries
continue to apply. No asset, collector, route, schema or runtime change is made
by this document.

## A consistent evidence story

1. **Orient.** Place a brief factual summary above the primary visual: named
   resource, selected generation/window, valid intervals, gaps and latest attempt
   versus fact age. A pending, partial or expired view says so before any chart.
2. **Compare.** Show a declared before/after period or receive/send pair within
   the selected scope. State units, estimator, intervals and comparable coverage;
   if there is no comparable baseline, say that comparison is unavailable.
3. **Locate.** Use bounded interface small multiples or an exact-value table to
   identify an observed resource. A maximum interface delta does not attribute
   traffic to a host/service/rule or represent unique routed gateway bytes.
4. **Explain.** Expose raw totals, exact delta and elapsed nanoseconds, source
   generations, identity clues, separate attempt intervals and discontinuity
   reason. Later related events retain their own source/time/coverage; proximity
   in time is correlation and does not establish causation.
5. **Act deliberately.** Offer ordinary authorized links/forms. Today these are
   observation detail, Reload view, Load current observation and Request
   collection. Keep applying/confirming policy in its reviewed future workflow.

Example summary template, filled only from validated evidence: “For this
interface and retained window, {valid} intervals have receive/send estimates;
{excluded} intervals have no estimate. Counter facts completed at {time}; latest
attempt result is {status}.” A comparison may add an observed byte/rate difference
with coverage. Put limitations beside the summary. Label an operator explanation
as interpretation, not an observed cause. Avoid automated health scores and
phrases such as “safe,” “healthy tunnel” or “recovered” without domain evidence.

## Visual language

Use system sans-serif for prose and controls and monospace for identifiers,
addresses, exact counters and technical times. Keep neutral surfaces, fine rules,
restrained warm red brand accents and modest corners. Derive canvas axes, grids,
labels, legend, focus and surfaces from project-owned light/dark CSS tokens,
including the Console's existing surface/ink/muted/rule/accent/focus roles.
Proposed measurement/status/resource roles must be reviewed in both themes;
this document does not change existing CSS or claim contrast acceptance.

| Meaning | Proposed visual treatment | Non-color evidence |
|---|---|---|
| Receive/send or another ordinary paired measure | Blue/teal, distinct strokes; receive solid, send dashed | Stable names, units and exact table columns |
| Attention, stale or partial coverage | Amber annotation/marker, not an alarm-colored ordinary series | Status text, affected interval and reason |
| Verified error | Red marker/text with neutral surrounding surface | Exact qualified error/status, time and scope; PF disabled is not automatically an error |
| Unavailable, absent or unknown context | Gray gap/annotation | Unavailable/unknown text; never a gray zero-valued series |
| Compared resources | Separate categorical palette, independent of status and receive/send colors | Resource name, stable symbol/stroke and persistent identity mapping |

Assign categorical identity from the observed resource/context, not rank or
arrival order. Preserve mappings through refresh and sorting. After identity
change, distinguish the new observed identity and break continuity. Cycle
stroke/symbol labels before colors become ambiguous; use bounded small multiples
or tables instead of adding unlimited lines. Review text and graphical contrast
against WCAG 2.2 AA targets in light and dark; color never carries meaning alone.

Use aligned small multiples with a common x-window and a shared y-scale when
comparing magnitude in the same unit. If independent scales are necessary,
label each clearly and do not visually rank heights across panels. Each visual
states B/s versus bytes or other exact units, decimal prefixes, timezone, scale,
interval definition, aggregation and observed/selected coverage. Zero belongs on
the ordinary rate baseline. Distinct units get separate panels. No decorative
gauges, 3D, misleading dual axes, trend smoothing, invented interpolation,
animated transitions or undocumented percentile/forecast calculations.

Use uPlot only for applicable time-series charts. Project HTML/CSS supplies
status summaries, ranked tables, legends, selection and detail; bounded Go SVG
supplies relationships/matrices or existing no-JS interval graphics outside the
enhancement. Do not add a second chart engine, framework, SPA, UI kit or animation
library. The [upstream uPlot project](https://github.com/leeoniya/uPlot) documents
missing values and cursor synchronization; it does not supply general data
validation/aggregation. Preserve the
[MIT license and copyright notice](https://github.com/leeoniya/uPlot/blob/master/LICENSE)
when a future approved slice vendors assets. Upstream performance examples are
not Arxwall acceptance evidence.

## Honest values, intervals and aggregation

History v1 supplies canonical uint64 decimal strings, exact delta strings and
elapsed nanoseconds. Keep these and opaque generation/resource identifiers exact
in semantic tables and any later approved exports. Never round-trip them through
JavaScript Number, shorten an identifier into an export key, or call a rounded
chart coordinate an exact observation. There is no new export feature here.
Go validates the public response and computes rates with integer/rational
arithmetic. Approximate bounded floating coordinates are presentation only;
the table and labelled rounded B/s estimates remain the comparison oracle.

Render each valid mean as an independent interval from the previous counter
completion to the current completion, preserving actual attempt intervals in
detail. Do not connect neighboring interval means with a diagonal line, extend
a mean into an unobserved period or bridge a null. A stepped renderer alone is
insufficient unless its endpoints/gap handling match those intervals. uPlot
cursor hit-testing must select a covering valid interval or report unavailable,
not choose a nearest value across a gap. Test endpoint collisions explicitly.

Baseline, failed counters, uncertain identity, missing interface, reset,
nonpositive/overlapping/long timing and unknown future semantics produce explicit
gaps without estimates. A reset starts a new baseline, not negative traffic.
Known successful zero remains zero. Retained stale facts do not create new
history points. Identity clues are not proof of interface lifetime; unobserved
recreation and wall-clock/non-atomic read uncertainty remain stated. Section fact
and attempt times, interface and counter intervals, and history coverage are
independent and must not be collapsed into one “updated” timestamp.

For comparable-window summaries, use whole valid intervals contained in the
selected window. Sum exact byte deltas and divide by the sum of their exact
elapsed time for a duration-weighted observed rate. Report valid duration,
uncovered duration, excluded boundary intervals and interval count; do not
extrapolate across gaps or prorate an intersected interval as measured bytes.
An unweighted mean of rates is inappropriate for irregular intervals. Peak means
peak observed interval mean, not instantaneous line speed. Before/after periods
need the same resource identity and disclosed comparable coverage; absent or zero
baseline makes a percentage change unavailable rather than infinite success.

Compare resources over common valid whole intervals only when that comparison
is meaningful, otherwise show separate coverage and refuse the rank. Routed,
bridge, VLAN and tunnel counters may overlap: never sum them into unique gateway
volume. There is no WAN utilization percentage without qualified link capacity,
nor host/rule/application attribution without public supporting contracts.
Future server aggregation/decimation must preserve gap/reset boundaries and
extrema semantics, name bucket duration and coverage, and retain exact detail.
Do not silently drop series or use downsampling to erase an error.

## Progressive drill-down and refresh

The selection consists of resource name plus observed identity/context, exact
evidence generation, requested time window and selected interval/source
generations. Go validates it and binds all table/detail reads to the same retained
evidence. Different sections retain their own collection windows. A same-name
resource from another context is not an automatic substitute.

Within a future approved Console selection design, chart pointer/interval
selection and ordinary keyboard HTML forms/links must reach equivalent evidence.
Offer labelled start/end or interval choices, Apply selection, Reset to retained
window and clear breadcrumbs. Every detail has a full-page equivalent. Preserve
selection in reload/back navigation and any cross-view links; use an ordinary
detail table if the present public contract cannot support a requested detail.
No new Console URL fields or Core selectors are specified here.

Synchronized cursors are useful across qualified aligned small multiples: display
the same time and covering interval, resource name/unit and explicit gaps in each
panel. Cursor sync cannot imply atomic observations or common generation when
those are absent. Keyboard selection updates the same persistent text/detail;
canvas hover/tooltips are supplementary. Do not announce every pointer movement
to assistive technology, steal focus, or require a drag operation.

Current HTMX reload is manual, preserves the complete validated selection and
does not request collection. Keep this behavior for slice A. Qualified expiry,
absence, pending and backend-authority errors remove obsolete charts/tables and
show their exact explanation; never retry current evidence silently. Transport
loss may retain the displayed evidence only with the existing “not updated”
announcement and its original generation/time. Loading current is an explicit
action, retains the interface name, and reports identity changes or absence.

If a later approved slice adds automatic refresh, preserve resource/window/
generation/interval selections and pause automatic movement during historical
inspection, keyboard interaction or hidden tabs. Label paused versus live and
require explicit Resume/Load current; never move the visible window under the
operator. A browser timer cannot change Core collection cadence or authority.

## Lightweight integration direction

Core's Go code owns collection/cache, authorization, validated public evidence
and bounded management queries. Console's Go client independently validates that
contract, authorizes the browser view, and prepares bounded aggregation and
presentation. Neither Console templates nor browser charts reach PF, privileged
helpers, native commands, configuration files or private worker frames. A browser
interaction grants no authority; existing bearer/backend and cookie/browser
boundaries, Host/Origin/CSRF, session/admission limits and no-store remain intact.

Plan locally served pinned uPlot JS/CSS with exact version/revision, source URL,
distribution hashes, upstream MIT notices and inventory in Console's established
third-party/provenance locations. Review advisories and upgrade/removal under the
dependency policy and applicable ADR. Use upstream distribution artifacts with
no runtime CDN or Node requirement; no bundler/framework/service is implied.

A small project-owned adapter maps theme tokens, initializes only validated
bounded data, handles resize and preference changes, and destroys chart instances.
Before workspace replacement, disconnect resize observers, cursor sync groups,
event handlers and pending work; initialize the new workspace once. Handle error
swaps, navigation, out-of-order completions and logout. Initialization failure
leaves the semantic summary/table and existing fallback usable. Avoid duplicate
canvases, detached charts and long-lived per-swap registries. Bound high-DPI canvas
dimensions and throttle cursor/resize work; do not create a redraw polling loop.

Preserve the current self-only script/connection/style CSP, with no inline/eval
exception, and HTMX's disabled evaluation/script processing/history snapshots/
injected styles. Prove any uPlot dynamic styling and data handoff work under this
policy in actual browsers before accepting enhancement. Define a bounded escaped
non-executable data handoff in the approved EDD; do not embed authority or private
diagnostics. If integration cannot meet CSP, retain the current SVG/table view
while resolving it through review, rather than weakening the policy.

## Proposed budgets, not measured support limits

Approve and measure these targets in the scoped packet. Preserve stricter
existing caps; a presentation budget cannot enlarge a management contract.

| Area | Slice A proposal | Later comparison gate |
|---|---|---|
| Source/presentation points | One interface, two measurement series, at most 360 source frames; at most 720 x-coordinates per chart if interval endpoint expansion is used, at most 1,440 numeric y-values | At most four interface panels/eight measurement series and 2,880 x-coordinates total per view; require bounded composition review before use |
| Payload | Target at most 256 KiB uncompressed chart data per view; management response ceiling remains 2 MiB; oversized evidence fails visibly | Same view target initially; exceeding it requires a reviewed reduction/detail strategy, not silent truncation |
| Static enhancement | Target at most 128 KiB uncompressed total pinned uPlot JS/CSS plus project chart adapter, excluding existing HTMX/base CSS | Record bytes and hashes at chosen release; review an over-budget artifact rather than assuming compression solves memory |
| Queries/concurrency | One existing history response for the selected interface; no native work on reads; at most one outstanding enhancement reload per workspace | At most four history reads at one retained generation, at most two concurrently; whole-view bounds and cancellation required, incomplete panels explicit |
| Retention/cadence | Existing in-memory ceiling of 360 frames/one hour, not guaranteed coverage; Core's current 10-second default, continuity separation at most 30 seconds; explicit manual reload only | No longer retention or faster collection without Core design; any later optional browser refresh no faster than 10 seconds, paused during historical inspection |
| Server resources | Existing M1 target: combined Core/helper/Console warm RSS at most 128 MiB, idle CPU below 1% of one core over five minutes; no new process per request | Measure slice addition within that envelope on recorded AMD64 hardware; VM smoke is not appliance performance |
| Browser memory | Incremental retained chart heap target at most 16 MiB for slice A; after 100 swaps and settled cleanup, growth at most 1 MiB versus initialized baseline, no live detached charts/listeners | Initial comparison target at most 32 MiB; name browser/hardware/GC protocol and separately record canvas/process memory, not just JS heap |
| Interaction/latency | Cached server page p95 under 250 ms for 10 readers (M1 target); chart initialization/resize p95 under 100 ms; cursor/selection feedback p95 under 50 ms on recorded client | Same targets for bounded fixture; record device-pixel ratio, viewport, browser, failure percentiles and measurement method; upstream benchmarks are excluded |

If a requested resource/window exceeds bounds, state the limit and offer an
explicit narrower scope or paged exact detail. Do not silently discard a selected
series. Budgets for future rule/event views need their owning milestone's
cardinality, retention/drop and native-pressure design before build pickup.

## Requirement and test traceability

These IDs are stable planning IDs; each future scoped Test Design records
applicability and actual outcomes. No row is marked passed by this proposal.
They supplement M1 IDs and EW-005/EW-009/EW-010, not replace native exit gates.

| Requirement / test | Exercise and required result | Existing trace / owner |
|---|---|---|
| DASH-001 / DASH-T01: exact evidence | Max uint64, genuine zero, nullable fields, exact generations and rational interval/weighted-rate oracles; table and future export preserve strings; floating coordinates never become facts | M1-002/005, COUNTER-01/CONTRACT-01; Console + independent Conformance |
| DASH-002 / DASH-T02: gaps and uncertainty | All published history vectors, reset/recreation clues, failure, stale retention, unknown semantics, timing and endpoint collisions; no bridging/nearest-value gap substitution or stale new samples; uncertainty and coverage visible | FAIL-01/COUNTER-01; Core contract + Console + Conformance |
| DASH-003 / DASH-T03: scoped comparison | Irregular intervals, partial windows, absent/zero baseline and overlapping interface accounting; exact duration-weighted summaries with excluded coverage, stable resource identity; unsupported attribution refused | CONTRACT-01/LIMIT-01; Console + Conformance; slice B extends fixtures |
| DASH-004 / DASH-T04: drill-down parity | Pointer, synchronized cursor, HTML selection/reset/breadcrumb and full-page/detail paths preserve resource/time/generation; reload/back/expiry/restart never substitute current evidence; keyboard parity | M1-005/006, CONTRACT-01/UI-01; Console + public Conformance + browser review |
| DASH-005 / DASH-T05: authority | Forged chart selectors/HX headers, oversized payload, hostile labels, missing/expired session, wrong Host/Origin/CSRF and credentials; denial before backend work; no browser bearer/private frame/helper access | M1-003/004, PRIV-01/AUTH-01/HTTP-01; all repositories at their boundaries |
| DASH-006 / DASH-T06: accessible semantics | No-JS and blocked/failed chart script; keyboard-only selection and reset, screen-reader summary/table/status, focus, narrow/zoom overflow, reduced motion; equivalent observations/actions without canvas | UI-01, WCAG 2.2 AA target; Console real-browser/manual evidence |
| DASH-007 / DASH-T07: visual identity | Light/dark/preference change, blue/teal paired strokes, categorical stability after reorder, contrast, symbols, units and scales; no color-only state or brand-red ordinary-rate encoding | UI-01; Console real-browser/manual evidence |
| DASH-008 / DASH-T08: browser/security compatibility | Exact Safari/Firefox/Chromium versions; real scripts, current CSP including style attributes, responsive/high-DPI resize, sync/gap hit-testing and full-page fallback; no inline/eval/CDN or authentication relaxation | HTTP-01/UI-01/BUILD-01; Console; HTTP-only Conformance cannot satisfy executed JS |
| DASH-009 / DASH-T09: HTMX lifecycle | 100 full/fragment/error swaps, rapid repeated reload, resize/theme changes, out-of-order completion, navigation and logout; one initialized chart set, clean destruction and bounded retained memory; no old evidence after qualified expiry | LIMIT-01/UI-01; Console real browser with asset/source closure |
| DASH-010 / DASH-T10: performance bounds | Maximum source/view fixture, query concurrency/cancellation, 10 readers, client cursor/resize and settled swap memory; measure table budgets, visible bounded refusal and no forwarding-resource interference | M1-007, LIMIT-01/PERF-01; Core + Console + native qualification |
| DASH-011 / DASH-T11: native qualification | Identified three-repository candidates on disposable OpenBSD 7.9 AMD64, exact API/CLI/HTML/chart data agreement, native no-change/privilege/restart and independent IPv4/IPv6 forwarding where applicable; browser execution separately identified | M1-008/009, NATIVE-01/NOCHANGE-01/RESTART-01/BUILD-01; Conformance + native receipts |
| DASH-012 / DASH-T12: provenance | Exact asset/release/hash/license notices, reviewed adapter/CSS/source closure, local-only delivery and upgrade/removal; tampered/remote/unapproved scripts rejected by independent oracle | Dependency policy, BUILD-01; Console + Conformance; no assets introduced here |
| DASH-013 / DASH-T13: workflow truth | Public-capability absence, stale/error/pending/partial panels, summary observation versus interpretation, later event correlation and unavailable mutations; no health/protection/forecast/recovery claim from unsupported facts | M1-002/003/006, FAIL-01/UI-01; Core review + Console + Conformance |

For current-data slices, independently derive expected values from public vectors
and selected raw pages, without sharing Console aggregation code or importing
Core packages. Preserve exact table/SVG oracles when adding a separately reviewed
uPlot asset/data oracle; accepting scripts must not disable hostile-text or
arithmetic checks. Executed cursor, focus, CSP and cleanup assertions need real
browsers, not an HTTP parser. Native tests use disposable systems/networks and
record source/kernel/errata/client/fixture receipts and limitations. Never run
these gates on the live fiber gateway or existing NAS/compute services.

Record passing, failing, skipped and not-yet-exercised cases separately. Existing
native history/PF/manual-reload receipts remain unchanged. This planning change
creates no uPlot, accessibility, performance, hardware or new OS support evidence.
