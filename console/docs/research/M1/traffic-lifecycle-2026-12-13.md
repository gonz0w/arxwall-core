# Traffic preview lifecycle and accessibility checks

Console revision `2efd4c08de0de631d450121ed1957ac54edc5ca1` followed up on
[PR #168](https://github.com/gonz0w/arxwall-core/pull/168) and tested
[A06–A08](../../../../docs/milestones/M1/traffic-dashboard/TDD.md) for
[#137](https://github.com/gonz0w/arxwall-core/issues/137).
The interactive chart remains disabled in the installed Console. See the
[operator walkthrough](traffic-preview-2026-12-13.md) for selection and gaps.

## Reproduce on loopback

From a prepared `console/` checkout run

```sh
node --test tools/tests/*.test.cjs
ARXWALL_TRAFFIC_QUALIFY=1 sh tools/go.sh test -timeout 15m -run '^TestTrafficQualification$' -count=1 -v ./internal/console
```

Open the printed address in a foreground tab and leave it visible until the
JSON result appears above the workspace. Remove `#qualify` for keyboard checks.
Stop the fixture with Ctrl+C. The opt-in test serves only synthetic data and
local assets. It bypasses sign-in and never starts a native reader. The
measurement hooks and endpoints exist only in the Go test.

The script alternates 50 expired responses (410) with 50 full histories (200)
through HTMX. Each reload starts with two clicks. Exactly one request must
leave, the busy state must clear and the new reload link must regain focus.
The full view has 360 rows, 359 intervals, 141,525 decoded JSON bytes, one
plot, one observer and five adapter listeners bound to one abort signal. The
expired view has none. The old workspace must be detached and empty. Every retired canvas must have both dimensions zero.
A cancelled request must leave the first chart usable.

## Client results

December 13, 2026. Mac17,7 arm64, macOS 27.3 (26C5047e). Safari ran with remote automation off.
Firefox and Chrome used fresh headless profiles. All three finished 100 swaps
with no reported script errors or CSP violations. The test also dispatched
persisted page transitions to instrument the initial chart. Real Back navigation
was checked separately below.

| Browser | CSS viewport / DPR | Backing pixels / minimum bytes | Mount | Resize | Selection |
|---|---|---|---|---|---|
| Safari 27.3 | 1512 × 739 / 2 | 2468 × 560 / 5,528,320 | 7 / 19 | 1 / 1 | 1 / 1 |
| Firefox 162.0 | 1366 × 683 / 1 | 1088 × 280 / 1,218,560 | 10 / 37 | 1 / 1 | 1 / 1 |
| Chrome 159.0.8154.59 | 1220 × 750 / 1 | 942 × 280 / 1,055,040 | 1.8 / 11.9 | 0.4 / 0.4 | 0.2 / 0.2 |

Times are nearest-rank p95 / maximum in milliseconds, rounded to 0.1 ms.
Performance marks cover pageshow or afterSettle capture through plot ready
(51), setSize through draw (50), and pointer dispatch through synchronous
feedback (50). The probe verifies the first interval displays genuine zero.
These timings exclude network, final display paint and human response.
Backing estimates use four bytes per pixel and exclude compositor copies.

## Lifetime and memory

For an independent run use `#controlled` instead of `#qualify`. Wait for the
first plot, call `await qualify(2)` and then `await qualify(50)` twice. Sample
after each call with the same 360-row view attached. The probe tracks retired
nodes through weak references. Evaluate `retiredTraffic()` after collection.
Use `retiredWrapper()` only after measuring because an inspector can retain it.

Chrome used two DevTools Protocol HeapProfiler.collectGarbage calls 600 ms
apart per sample, then Runtime.getHeapUsage, Memory.getDOMCounters and summed
`ps` resident KiB for SystemInfo.getProcessInfo PIDs. These are whole-page
and browser process measurements. Shared pages may be counted multiple times.

| State | JS heap bytes | DOM listeners | Process RSS KiB | Retired canvases / workspaces |
|---|---:|---:|---:|---|
| Expired page, no chart | 733,092 | 25 | 940,704 | — |
| Maximum, before warmup | 1,120,700 | 48 | 1,027,248 | 0 / 0 |
| 4 swaps | 1,501,180 | 48 | 1,069,648 | 0 / 0 |
| 104 swaps | 1,956,908 | 49 | 1,133,360 | 1 / 0 |
| 204 swaps | 2,089,716 | 49 | 1,161,744 | 1 / 0 |

The first measured 100 swaps added 455,728 bytes, within the 1 MiB allowance.
The second added 132,808. Even the entire measured JS heap stayed below
16 MiB. DOMDebugger.getEventListeners on the surviving detached wrapper
identified one capturing click handler from the pinned uPlot script. The
wrapper and its 0 × 0 canvas stayed at one across both runs. The adapter had
no surviving observers or handlers on expired pages. No vendor code changed.

In an earlier Firefox run, 99 old workspaces were still reachable 20 seconds
after 304 swaps. The reload handler now empties only the detached workspace
after a successful outerHTML swap. With that fix, at 4, 104, 204 and 304 swaps,
Firefox reported 4, 2, 0 and 0 old workspaces after 4.5 seconds of settling.
At 304 plus 20 seconds it reported zero retired workspaces, canvases and
wrappers. Summed resident KiB from `ps` for the disposable Firefox process
and descendants went from 2,170,784 after warmup to 2,653,568, 2,811,856
and 2,803,904, then 2,728,688 after the extra wait. Process memory remained
above warmup even after the nodes disappeared.

One Safari memory run timed out while another tab was opened. A foreground
repeat reported zero retired workspaces, canvases and wrappers after 4, 104
and 204 swaps and again 12 seconds later. Safari process memory was not
isolated from the shared browser. Neither Safari nor Firefox provided forced
GC or comparable JS heap counters through this harness. Their weak reference
counts cannot establish heap compliance. Leave these budgets open.

## Operator checks

1. Tab to **Jump to source table** and press Enter. Focus lands in the
   **Traffic history data** region. Tab once to **Skip source rows**, press
   Enter to reach **Return to traffic chart**, and press Enter again to
   focus the estimated traffic heading. Tab past the skip link instead to
   inspect rows. The shortcut stays visible while focused.
2. Activate the second row's **Inspect source interval**. Confirm the UTC
   completion and generation in the detail. **Reload view** preserves the
   selection. **Reset window and source selection** removes it while keeping
   the generation. Chrome keyboard input passed with scripts enabled and
   disabled. HTMX restored focus to Reload view after a successful swap.
3. In Chrome's accessibility tree, verify a captioned table inside the named
   region, 360 distinct accessible link names including UTC and generation,
   a persistent polite, atomic status region and a decorative plot excluded
   from the tree. The tree and link labels passed inspection. A human
   screen-reader walkthrough remains pending.
4. At 390 CSS pixels the 2,066 px table scrolled inside a 352 px region.
   The page stayed at 390 px including with scripts disabled. At 610 px
   and DPR 2 the page stayed at 610 px. Applying 200% CSS zoom to the
   1,220 px view also kept overflow within the table. Browser toolbar zoom
   remains a separate manual check. Reduced motion and both themes were
   exercised. Minimum calculated contrast against page and surface colors
   was 5.04 to 1 for muted text, source links and focus color, and 5.50 to 1
   for the receive and send keys. Solid and dashed lines distinguish direction.
5. Use Back from source detail. Safari reported persisted pageshow and
   restored one canvas and 360 rows. Firefox and Chrome loaded fresh pages
   with the same counts. Chrome cited no-store among cache exclusions.
   Holding a real Chrome XHR across synthetic pagehide/pageshow and then
   releasing it left the original workspace, one canvas, an interruption
   message and no busy state. A fresh retry replaced the view successfully.

At DPR 3 Chrome fell back to SVG. In one emulated return to DPR 1 the
library still reported 3, so the adapter correctly kept the fallback until
a full reload. Keep the ratio guard and CSP intact.

The [asset inventory](../../../third_party/uplot.json) pins the 61,210-byte
chart bundle. SHA-256 prefixes for the browser inputs were `d98a62a2e46cf34e`
(adapter), `e6afe162faa9e968` (reload), `9466af62848282e9` (CSS),
`2be7622f00b50e47` (template) and `e27920489b5aa80c` (test script).
The public contract, authenticated browser integration, appliance measurements
and [independent qualification](https://github.com/gonz0w/arxwall-core/issues/147)
remain separate from this loopback result.
