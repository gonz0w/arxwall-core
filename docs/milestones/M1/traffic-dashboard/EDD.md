# Traffic dashboard engineering design

Status: Proposed for maintainer review. Related: [PRD](PRD.md), [Test Design](TDD.md).

## Boundaries and proposed Console selectors

Core [history v1](../../../contracts/history-v1.md) is unchanged. Console validates
its public response independently, prepares exact arithmetic and presentation,
and serves ordinary authenticated Go pages. The browser receives no bearer token,
private worker frame or native-execution capability. One history request includes
only interface and optional generation; presentation selectors never reach Core.

The existing `/traffic` inventory view remains. On `/traffic?interface=...`, add
optional `start`, `end` and `interval` alongside existing `generation`. Reject
duplicates, unknown fields, controls, noncanonical values or queries over the
existing 512-byte encoded limit before any backend request. Canonical decoding
and outgoing query limits both apply; valid Unicode must not bypass expansion
bounds. Ordinary form/links use escaped `net/url` encoding and Go templates.

`start` and `end` must appear together, in canonical UTC RFC3339Nano form (at most
30 bytes each), and start must precede end. Requested duration cannot exceed
3,600 seconds. Omission selects the returned retained completion window. The
actual available endpoints are the minimum/maximum sample completion times;
generation order is never rearranged to manufacture continuity. A single-point
window has zero duration and a baseline, without a rate.

After one validated response, reject a requested window outside the available
window with fixed 400 text; do not clamp it. A bounded requested window containing
no valid interval is legitimate and shows unavailable summary/gaps. Interval
selection is optional and names the exact right-hand source generation using the
existing canonical generation syntax and selected cache context. Resolve it only
against the returned bounded samples; missing selection yields fixed 404 text,
without a second read or current fallback. A selected baseline/failed frame still
has exact source detail and an unavailable rate. If a window is present, the
selected frame's completion must lie in its closed boundary; otherwise return
the same fixed unavailable-selection error.

Full-page forms and generated links pin the response's resolved evidence
generation even if the incoming request selected current. Reload preserves all
validated selectors. Reset removes start/end/interval while preserving interface
and pinned generation. Load current is an explicit ordinary link that preserves
interface and removes generation/start/end/interval; it never silently substitutes
a same-name source during retained inspection. Existing back navigation and
manual HTMX behavior remain. No new asynchronous form workflow is required.

## Exact aggregation and interval geometry

Use the existing independently validated rate eligibility predicate. For every
eligible adjacent source pair, interval endpoints are previous/current counter
completion times. Treat the estimate as covering `[left, right)`; at a shared
endpoint select the interval on the right, never the nearest sample. At the final
right endpoint, which no interval covers, report no covering estimate. A pointer
inside a gap selects no estimate; raw frame details remain ordinary links.

Draw each valid interval separately with a first-party uPlot custom path renderer,
using independent move/line segments. Do not depend on generic stepped/linear
interpolation or `spanGaps`. Adjacent means have no connecting vertical/diagonal
segment. The same Go-prepared interval set drives SVG and enhanced geometry.
Clip displayed geometry to the selected window, but identify intersected boundary
intervals as partial and exclude them from measured-window summaries. Never
prorate their bytes or invent interval endpoints as new source observations.

Sum exact deltas and elapsed nanoseconds only for whole valid intervals contained
in the requested window. Divide summed bytes times 1e9 by summed elapsed time
using arbitrary-precision integers/rationals. Report the exact summed byte and
duration strings plus rounded B/s, valid count, boundary exclusions, unavailable
frame count and uncovered duration. If no duration is covered, rates are
unavailable. Peak means maximum included interval mean, not line speed.

Do not combine intervals across observed identity changes in one comparison
summary. If included intervals have differing identity clues, show separate
identity segments with their own coverage or mark the combined comparison
unavailable. Counts/total coverage may describe the window without attributing
one rate to a single lifetime. Backward clocks/unknown semantics produce gaps.
Deduct the union of eligible whole-interval time coverage from requested duration;
do not double-count overlapping wall-clock periods across separate segments.

## Non-executable data and local assets

Use the [proposed immutable uPlot pin](../../../adr/0021-traffic-chart-enhancement.md).
Console implementation records LICENSE/NOTICE, distribution SHA-256 and template
SHA-384 SRI, local static routes and a first-party adapter hash. No build bundler,
Node runtime, CDN, external font or additional chart library is needed in product.

Serialize a bounded version-1 presentation object with Go `encoding/json`, then
render it as ordinary escaped text inside `<template id="traffic-chart-data">`.
Read `template.content.textContent`; never cast data to trusted HTML/JS, use inline
scripts, or fetch data from chart code. Cap both decoded JSON and its escaped
HTML contribution within the existing page/response bounds. Test literal closing
tags, quotes, ampersands, hostile Unicode and unknown additive fields.

The object binds interface and selected generation/window; source frames preserve
exact identifiers, UTC endpoint strings, canonical decimal strings and availability.
Go alone computes rounded rates and finite approximate plot coordinates relative
to a declared UTC origin. Nanosecond times/uint64 values are never converted into
JavaScript Number facts. A precision collision that collapses an interval's
approximate endpoints makes enhancement unavailable for that interval, visibly;
SVG/table exact evidence remains. Neither clipping nor rounding changes the oracle.

The proposed page object has `version` (integer 1), `interface` and `generation`
(strings), `requested` and `available` (start/end UTC string pairs), `origin`
(UTC string), `summary` (exact string totals/durations, integer counts and nullable
rounded-rate strings), and `intervals` (at most 359 objects). Each interval names
`left_generation`, `right_generation`, `left_completed`, `right_completed`, exact
`received_delta`, `sent_delta`, `elapsed_ns`, rounded `receive_rate`/`send_rate`,
finite approximate `x1`/`x2`/`receive_y`/`send_y`, and `included` (boolean for whole
window containment). Non-estimated frames remain in the semantic source table;
they never acquire invented numeric coordinates. The table retains all source
frames with window inclusion/exclusion text and links, including both frames
supporting any displayed boundary interval. Missing aggregate comparison rates
are JSON null, never zero. Review/pin independent page-object vectors in Console
and Conformance before shipping; this is a page representation, not a Core API.

For uPlot axes, prepare bounded sorted unique approximate x endpoints without
reordering source frames or recalculating continuity; use explicit numeric x
range relative to origin and UTC-labelled ticks. Custom paths use interval
objects directly. Disable generic series point rendering/selection/interpolation.
Geometry ordering cannot turn a reset/failed frame into a valid interval.

## Lifecycle and failure

Load pinned scripts in deferred order on authenticated selected-history full
pages, including unavailable views that could later become ready. The adapter
initializes at most one instance for a validated workspace, keeps SVG visible
until initialization succeeds, and leaves exact HTML evidence always available.
Do not hide/remove the fallback on a thrown error. A zero-sized/hidden container
waits for a bounded resize callback; it never starts a redraw timer.

Register cleanup for approved workspace replacement/HTMX element cleanup,
pagehide/navigation and logout. Destroy uPlot, disconnect ResizeObserver, remove
preference/pointer handlers, cancel queued animation frames, and release references.
Reinitialize once after swap/pageshow, including back-forward cache restoration.
Duplicate initialization is idempotent. Error swaps destroy old geometry and
contain no retained chart data. Cancelled/transport-failed swaps preserve the old
instance and original evidence. Existing reload request serialization/focus/status
policy is retained; validate response headers before destruction.

Use project CSS light/dark tokens, receive solid blue/send dashed teal, UTC axes
and decimal B/s. Disable uPlot nearest-series value tooltips/default legend value
selection and drag zoom. Pointer clicks use explicit interval containment and
navigate to the same escaped ordinary interval-detail href as the HTML link;
hover is supplementary text without live-region chatter. No cross-chart sync in A.
Theme/resize updates stay within frame/canvas caps and respect reduced motion.

If device-pixel ratio exceeds 2 or a later preference/resize crosses the backing
cap, destroy the enhancement and show the SVG/table explanation; do not change
uPlot's global pixel ratio or browser settings to meet a claimed bound.

Preserve the exact existing self-only script/connect/style CSP and disabled HTMX
eval/script processing/history snapshots/injected styles. No nonce/inline/eval
exception is proposed. Classify every violation by source and control phase;
an unexplained violation cannot close the executed-browser CSP gate.
