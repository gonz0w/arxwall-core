# Ordinary traffic windows and exact summaries

Status: Implementation candidate. Date: 2026-10-10.
Tracking: [Console #14](https://github.com/gonz0w/arxwall-console/issues/14).
Canonical design: Core's [traffic packet](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/traffic-dashboard/README.md), reviewed in Core PR23.

Implement the packet's first ordinary HTML/SVG increment before enhanced charts.
Console validates paired canonical UTC `start`/`end` and an optional right-hand
source-generation `interval` on the existing interface-history view. Encoded
incoming/outgoing queries remain bounded to 512 bytes. Core receives only
interface and optional generation; one public history read is made per view.

All generated reload/reset/source links and GET forms pin the resolved evidence
generation. Reset keeps interface/generation; Load current deliberately removes
presentation selection and the generation. A window outside available completion
endpoints returns a fixed 400; an absent or outside-window source returns a fixed
404. Qualified fragment errors remove old facts. No retry, clamp or current
fallback occurs. Source rows outside the window have an explicitly labelled link
to inspect their source without a window, still at the same generation.

Summaries use arbitrary-precision delta/duration sums and exact rational means,
rounded only for display. Only whole valid intervals count; clipped SVG boundary
intervals are labelled and excluded, never prorated. Coverage is the union of
included completion intervals. Separate observed identity runs retain their own
summaries and coverage; combined rates/peaks are unavailable across those runs.
This does not infer interface lifetime or unique gateway traffic.

The source table retains every frame, exact values, interval eligibility and
window inclusion/exclusion. Selecting a baseline/failed frame preserves source
detail without a rate. One retained completion time has a baseline and zero
window duration; the window-submit control is disabled until distinct endpoints
exist. Ordinary controls, exact tables and existing disjoint SVG are usable
without JavaScript. No new script, asset, dependency or public Core contract is
introduced; strict CSP and the manual HTMX boundary are unchanged.

Host tests, native component evidence, independent public/HTML composition and
browser review have distinct scopes. Enhanced-chart CSP/data/lifecycle budgets,
all-browser/accessibility, forwarding/resources and complete M1 remain open.
