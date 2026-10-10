# Traffic dashboard Test Design

Status: Proposed for maintainer review. Related: [PRD](PRD.md), [EDD](EDD.md).
These are implementation/acceptance obligations, not passing results.

| Requirement / test | Fixture and level | Required result / gate |
|---|---|---|
| A01 / A-ARITH, DASH-T01 | Public history vectors, uint64 maximum, true zero, sums beyond uint64, irregular durations; Console unit/component and independent Conformance arithmetic | Exact table strings, arbitrary-precision weighted totals/rates, no Number-derived facts; host Go/race/fuzz + independent public oracle |
| A02 / A-INTERVAL, DASH-T02 | Every published gap/reset/status vector, touching endpoints, empty/single-frame windows, backward time and precision collisions | Separate horizontal segments; no diagonal/vertical bridges or nearest-value across gap; `[left,right)` hit-test agrees with exact source details; browser path/selection assertions |
| A03 / A-WINDOW, DASH-T03 | Whole versus clipped intervals, uncovered periods, different identity segments, overlapping wall-clock coverage | Boundary exclusions explicit, no prorated bytes, covered-time union, no combined identity/lifetime inference; independent rational oracle |
| A04 / A-SELECT, DASH-T04 | Full-page GET and pointer selection, reset/current/back, interval absent/outside-window, generation evicted/Core restarted | Equivalent detail; every request pins evidence; fixed unavailable errors; reset remains pinned; current explicit; no fallback or selector sent to Core |
| A05 / A-AUTH, DASH-T05 | Duplicate/unknown/malformed selectors, Unicode query expansion, overlong payload, forged HX/session/Host/Origin/CSRF and hostile text | Refusal before backend access where possible; existing authority unchanged; one history read, no injected data/script; bounded fixed errors |
| A06 / A-UI, DASH-T06/T07 | JavaScript disabled, asset/adapter blocked, keyboard-only, screen reader, light/dark, 390px width, 200% zoom, reduced motion | All facts/detail/forms work without canvas; stable focus/status, contained table overflow, labelled gaps, reviewed contrast and units |
| A07 / A-BROWSER, DASH-T08/T09/T12 | Exact local pins/SRI, strict CSP with blocked inline/eval/style controls; init/resize, 100 real HTMX swaps, errors/cancel/out-of-order, pagehide/pageshow/logout | No unexplained chart violation, one chart/observer set, clean destruction, no obsolete geometry on qualified errors; real browser execution required |
| A08 / A-LIMIT, DASH-T10/T11/T13 | Maximum bounded frames/data, canvas DPR/dimensions, 10 readers, source/client/native receipts | Hard bounds and visible refusals, recorded p95/heap/canvas/process results and limits; native/public and browser evidence separate |

## Public and native evidence

Conformance derives arithmetic/selection expectations from public vectors and
raw cached history without importing Core or Console implementation. Verify
generation/context, every source row, exact summary counts/deltas/durations,
interval endpoints and non-executable data. Full and approved fragment workspaces
agree at a selected generation, allowing only already documented read-time status
metadata. Test malformed data, expiry and current selection without retries.

Identify signed Core/Console/Conformance candidates and the complete selected
source/asset/vector/license hashes before tests and recheck afterward. Native
OpenBSD 7.9 AMD64 tests exercise actual counter/history/API/CLI/HTML data, Core and
Console restart/cache/session semantics, refusal paths and unchanged fixture
snapshots/teardown/base image. Existing receipts are historical, not qualification
of a later chart candidate. Independent dual-stack forwarding acceptance remains
required for overall M1 and cannot be inferred from this presentation slice.

## Browser execution protocol

Record actual Safari, Firefox and Chromium versions, OS/client hardware,
viewport, device-pixel ratio and source hashes. Browser-family substitutes and
HTTP parsers cannot close the named engine gates. A synthetic loopback page is
useful research but does not establish authenticated Console integration.

Use real served pinned scripts and current CSP. Register violation capture before
chart initialization; record source, directive and phase. Run a chart-free
baseline and deliberately blocked inline script/eval/style controls. Keep every
unexpected baseline violation in evidence; do not weaken CSP or quietly whitelist
unknown events. Verify hostile closing tags remain inert escaped template text.
Run exact interval/gap pointer selection plus ordinary keyboard selection/reset,
script-disabled fallback and initialization failure. Inspect canvas paths/data
alongside the source table; axes/labels alone do not prove correct series rendering.

For 100 actual successful full/fragment/error replacements, alternate maximum
and missing/expired fixtures. Include resize/theme changes, repeated clicks,
cancelled requests, transport loss, late completion, back navigation and logout.
Count instance/observer/listener ownership, detached chart roots and pending work
after settling; root removal alone is insufficient memory/cleanup evidence.

Measure initialization/resize/selection with performance marks around the actual
adapter and report sample count, p95/max and failures. Record baseline versus
maximum-fixture JS heap after supported forced GC/settling; distinguish tools
that cannot measure/force GC. Report canvas backing memory separately (4 bytes
per pixel per canvas minimum), browser process memory and exact measurement
method. Missing instrumentation is pending, never a zero-memory pass. Do not use
upstream benchmarks as Arxwall evidence or VM timing as appliance throughput.

## Gates and safe fixtures

Run each changed repository's check/lint/test/secrets/go-check; product code adds
race, bounded selector/document fuzz, source/provenance and independent contract
gates. New asset provenance must reject tampered/symlink/remote/unapproved files
and preserve upstream MIT notices. CI may cover portable semantics; explicit
native/browser receipts close their own gates. No native run is needed merely
to review this proposed documentation packet.

All network/native fixtures are disposable and isolated, all authority generated
and temporary. Close owned browser tabs, stop fixture servers and verify teardown;
never test on the live fiber gateway, NAS or compute cluster. Record pass/fail/
skipped/pending separately. Scope an incremental PR's claim to the tests actually
completed; release of enhanced charts requires the applicable A gates, while
complete M1/hardware/release support remains a separate decision.
