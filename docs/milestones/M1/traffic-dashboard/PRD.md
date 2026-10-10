# Traffic dashboard product requirements

Status: Proposed for maintainer review. Owner: Cam. Date: 2026-10-10.
Related: [EDD](EDD.md), [Test Design](TDD.md), [packet](README.md).

## Operator outcome

An authenticated operator selects an interface and understands receive/send
counter changes over retained evidence. The view shows which intervals support
each estimate and which are unavailable. An operator can select a time window
or source interval, inspect exact counters and reload the same evidence using
keyboard/full-page controls. Canvas interaction enhances those ordinary controls.

| Requirement | Observable behavior | Acceptance |
|---|---|---|
| TRAFFIC-A01 Exact evidence | Preserve source generations, uint64 decimal totals/deltas and elapsed nanoseconds; Go computes exact rational rates, displayed rounded to two decimals | DASH-T01, A-ARITH |
| TRAFFIC-A02 Honest intervals | Independent horizontal receive/send means over valid completion intervals; zero stays zero, unavailable intervals stay gaps; explicit source/fact/attempt times | DASH-T02, A-INTERVAL |
| TRAFFIC-A03 Window summary | Whole contained valid intervals only; exact delta sum divided by exact duration sum; interval count, covered/uncovered duration and exclusions visible | DASH-T03, A-WINDOW |
| TRAFFIC-A04 Equivalent selection | Ordinary GET controls select UTC window/source interval and reset within the pinned generation; pointer selection reaches the same detail; explicit current load preserves interface | DASH-T04, A-SELECT |
| TRAFFIC-A05 Read authority | One existing history read per view, separate browser/backend authority, bounded validation before backend access, strict CSP/no-store, no native operation | DASH-T05, A-AUTH |
| TRAFFIC-A06 Usable fallback | Summary, SVG, exact source table, forms and details work without JavaScript or if charts fail; light/dark, reduced motion, keyboard and narrow-screen support | DASH-T06/T07, A-UI |
| TRAFFIC-A07 Bounded enhancement | Local reviewed uPlot; clean instance/observer/event teardown on replacement, errors/navigation/logout; no polling or data fetch from chart code | DASH-T08/T09/T12, A-BROWSER |
| TRAFFIC-A08 Measured limits | Hard source/data/asset/canvas caps, explicit presentation refusal and named candidate/browser/native evidence; no performance claim from upstream examples | DASH-T10/T11/T13, A-LIMIT |

Rates are observed interval means in decimal B/s, not instantaneous throughput,
link utilization, unique gateway bytes or host/application attribution. Identity
clues cannot establish interface lifetime. Retained history is at most 360 frames
within one hour, not guaranteed complete coverage. Scope always includes interface,
generation/context, requested window, available window and observation status.

## Scope and budgets

Initial native profile remains OpenBSD 7.9 AMD64. Console consumes history v1;
no new Core API or collection capability is required. Select one interface and
two measurements. Comparison panels, synchronized multi-chart cursors, before/
after percentage comparisons, durable archives, exports, alerts and automatic
updates are later slices.

Hard presentation caps: 360 source frames, 359 candidate intervals, two series,
at most 720 endpoint coordinates and 1,440 numeric ordinate values; decoded chart
JSON at most 256 KiB; uPlot JS/CSS plus adapter at most 128 KiB uncompressed.
The existing 2 MiB backend response ceiling and 512-byte encoded history query
limits remain. Exact summaries use arbitrary precision because sums may exceed
uint64. No omitted interval becomes an estimated value.

The chart plot is at most 1,440 by 320 CSS pixels, enhancement supports
device-pixel ratios at most 2, and at most 2,880 by 640 backing pixels. At higher
pixel ratios retain SVG/table with an explanation rather than alter global
browser settings. Include axes/legend canvas dimensions in the backing cap.

Acceptance targets remain chart heap at most 16 MiB; after 100 settled workspace
swaps growth at most 1 MiB; initialization/resize p95 below 100 ms and selection
feedback p95 below 50 ms on recorded client hardware. Canvas/process memory is
reported separately from JS heap. Existing M1 combined warm RSS/idle CPU/cached
page targets remain, require recorded AMD64 measurements, and are not current
performance claims.

## Failure behavior

Expired, absent, pending, malformed and unauthorized evidence removes obsolete
chart/table facts under the existing full/fragment error policy. Never silently
load current or clamp a requested interval/window to available evidence. A
transport failure retains the original view only with the existing not-updated
announcement. Enhancement/presentation failure leaves valid semantic evidence
usable and states that the enhanced chart is unavailable. No chart interaction
changes collection cadence or firewall configuration.
