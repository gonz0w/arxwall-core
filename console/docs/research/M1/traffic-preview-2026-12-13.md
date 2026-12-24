# Inspect an interval in the traffic chart preview

The interactive chart is under review in
[#137](https://github.com/gonz0w/arxwall-core/issues/137). The installed Console
still uses the ordinary SVG and source table. The preview runs on loopback
with synthetic observations. It requires no firewall, token or native service.

From the prepared `console/` directory run

```sh
ARXWALL_TRAFFIC_PREVIEW=1 sh tools/go.sh test -timeout 10m -run '^TestTrafficBrowserPreview$' -count=1 -v ./internal/console
```

Open the printed address with `/traffic?interface=em0` appended. Stop the
preview with Ctrl+C when finished.

1. Find **estimated traffic**. Solid blue is receive, dashed teal is send.
   The first ten seconds show zero. The gap later in the chart means that
   no estimate covers that time. The source table explains each reading.
2. Point to a horizontal segment to read its UTC boundaries and rates. Select
   it or follow **Inspect source interval** on the same table row. Compare
   **Selected source interval** with the row's right-hand generation.
3. Use **Select window** with a start inside an interval. A clipped segment is
   excluded from the summary. **Reload view** keeps the selection. **Reset
   window and source selection** keeps the same evidence generation.
4. Disable JavaScript and reload. Use the ordinary links and controls to
   inspect the same facts. If the enhanced chart cannot fit, the pixel ratio
   exceeds two or a script fails to load, use the SVG and source table.

## Implementation and review

Candidate `f86bef68e0f926099b87efa1f5ca1b0a791dcc3a` shares one Go interval
decision between SVG and canvas. Each estimate has its own horizontal path.
Selection uses the half-open interval from the left completion up to, but
excluding, the right completion. Touching intervals select the right one.
Ambiguous overlaps and gaps select nothing. A collapsed coordinate or oversized
payload leaves the ordinary view in place. No chart request goes to Core.

The [asset inventory](../../../third_party/uplot.json) records SHA-256 and
template SHA-384 integrity. On December 13 the selected distribution, license,
`src/dom.js` and `src/uPlot.js` matched the immutable
[ADR 0021 revision](../../../../docs/adr/0021-traffic-chart-enhancement.md).
The repository adds one final line feed to the license. Tests verify both
hashes. The OSV npm query for uplot 1.6.32 returned no matching advisory on
that date. Review advisories again before release. JS and CSS including the
adapter total 60,979 bytes. No browser package manager is required.

Run the optional host checks from `console/` with

```sh
node --test tools/tests/traffic_plot.test.cjs
python3 -m unittest discover -s tools/tests -p test_uplot_pin.py
sh tools/go.sh test -count=1 ./internal/console
```

## Browser observations

The measurements below used a separate disposable Go test overlay with a real
Console session, synthetic reader and 360 frames at ten-second intervals on
macOS 27.3 arm64 (Mac17,7). The short preview above is for manual inspection.
The overlay used the normal page and fragment handlers with an external
same-origin test observer before the assets. It captured errors and CSP events,
checked zero, missing and valid rates, cancelled a request, then alternated
50 expired responses with 50 successful replacements using the Reload control.
Each replacement checked old canvas removal, new canvas and table presence or
absence, inert data removal on failure and focus restoration. Synthetic
pagehide/pageshow events exercised teardown and remount. The CSP stayed unchanged.

| Browser | Canvas backing pixels | DPR | Swaps | Unexpected CSP events | Successful swap p95 |
|---|---|---|---|---|---|
| Safari 27.3 | 2468 × 560 | 2 | 100 | 0 | 60 ms |
| Firefox 162.0 headless | 1088 × 280 | 1 | 100 | 0 | 35 ms |
| Chrome 159.0.8154.59 headless | 942 × 280 | 1 | 100 | 0 | 39 ms |

Timing covers afterSwap through two animation frames after settle, with 50
successful samples per browser. These timings do not establish the individual
initialization, resize or selection budgets. Safari remote automation remained off.
Chrome also exercised 390 CSS pixels, light and dark themes, reduced motion,
the 2880 × 560 wide canvas, DPR 3 fallback and restoration, blocked uPlot,
script-disabled SVG with all 360 rows, pointer-to-link equivalence and logout.
In a separate Chrome session, blocking a reload retained the same canvas and
360 rows with a failed-reload announcement. Retry succeeded. Enter on a source
link opened the detail, and Back returned to one chart and all rows. The browser
reported `persisted=false`, so Back did not exercise a cached page restoration.

An earlier Chrome run retained a detached workspace through computed style
captured by a chart callback. The fix reads colors into strings first. Using
Chrome DevTools Protocol forced garbage collection and Runtime.getHeapUsage
after four warmup swaps and after the next 100, page JS heap rose from
1,469,128 to 1,943,936 bytes (+474,808). An intermediate snapshot after
the style fix showed only the attached workspace but retained one old canvas
through the library constructor's cached accessor. Teardown now clears its
pixel buffer and releases the interval and link references. All three browsers
checked both dimensions were zero after removal. A final Chrome snapshot
confirmed one detached 0 × 0 canvas. DOM listener counts changed from 40 to 41.
These whole-page samples do not isolate the chart's own heap or establish zero
listener growth. The wide canvas alone needs at least 6,451,200 bytes at
four bytes per pixel.

Keep the preview disabled in production. Remaining
[A07 and A08 checks](../../../../docs/milestones/M1/traffic-dashboard/TDD.md)
include real back-forward cache navigation, late responses,
listener ownership, separate timings and process memory, Firefox/Safari heap
evidence, accessibility and target hardware. Independent public-to-page
validation remains with [#147](https://github.com/gonz0w/arxwall-core/issues/147).
