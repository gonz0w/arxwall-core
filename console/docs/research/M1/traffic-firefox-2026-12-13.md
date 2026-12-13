# Firefox memory during traffic reloads

December 13, 2026 · [#137](https://github.com/gonz0w/arxwall-core/issues/137)
· [Earlier measurements](traffic-resources-2026-12-13.md)

**Firefox counted unused buffer capacity in the tab total.** After the
change, the live heap grew by 800 bytes over 100 preview swaps. The tab
total grew by 2,181,565 bytes, of which 2,085,536 bytes were additional
free space in the tab's garbage collector buffers. Over the next 100
swaps the live heap grew another 688 bytes and the tab total fell by
19,962 bytes. The extra capacity has a real cost and its size varies by run.

The measured live heap meets the [16 MiB absolute and 1 MiB growth
limits](../../../../docs/milestones/M1/traffic-dashboard/PRD.md). The
broader total still exceeds 1 MiB growth in the first preview batch.
We report both without deducting unused space from either measurement.
The experiment covers two batches on one Firefox version. It cannot
establish an indefinite bound or qualify native appliance memory.
Safari remains pending. The interactive chart stays disabled by default.

## Change and behavioral checks

The ordinary SVG and table reproduced the increase with the chart adapter
and uPlot absent. In the pinned HTMX outerHTML swap, the replacement enters
the document immediately before the outgoing workspace. HTMX then walks
the outgoing tree, sending cleanup events and managing per-element state.
The Console now clears only the old table rows and SVG children at that
point. Controls, observers, chart listeners and the canvas keep their
existing teardown. Keep HTMX controls out of these static subtrees or
revisit their disposal before changing the template.

A separate counter on the document saw **8,059 → 136** HTMX
`beforeCleanupElement` events on one maximum-to-expired swap with the
bulk change. Each series alternated expired and maximum views and checked
the original focus, stale data, observer, listener and canvas conditions.
A cancelled `beforeSwap` preserved the evidence but initially left the
status saying it was reloading. The final script reports cancellation.
In Firefox the cancelled view and successful retry both retained 360 rows,
720 SVG lines and one canvas. Focus stayed on Reload view. Following the
second source link opened its selected interval.

## First 100 swaps, changes in bytes

| Script and view | Live heap | Tab JS total | Free buffers | Used buffers | Unique resident |
|---|---:|---:|---:|---:|---:|
| Merged #170 | 792 | 6,319,589 | 6,261,984 | 1,200 | 232,177,664 |
| Before, preview | 808 | 3,168,969 | 3,132,464 | 448 | 298,876,928 |
| Before, SVG | 280 | 11,586,304 | 11,475,792 | 2,400 | 316,129,280 |
| Bulk cleanup, preview | 800 | 1,120,702 | 1,041,600 | 240 | 92,471,296 |
| Bulk cleanup, SVG | 272 | 41,490 | -896 | -160 | 118,636,544 |
| Final, preview | 800 | 2,181,565 | 2,085,536 | 256 | 97,878,016 |
| Final, SVG | 272 | 41,493 | -896 | -160 | 119,701,504 |

The first row reproduced the discrepancy on base `324b73f`. The other
rows use the same repeated checkpoint probe. The bulk cleanup pair
predates the cancellation status fix. For the first comparison pair the
zone lookup returned two matches after 200 swaps, so those later buffer
counts were discarded. Earlier setup attempts without a unique zone
were also excluded. The final lookup preferred the top window's JS zone
and required one unique process and zone pair at each checkpoint.

## Final script, absolute bytes

| View | Checkpoint | Live heap | Tab JS total | Used buffers | Free buffers | Buffer admin | Unique resident |
|---|---|---:|---:|---:|---:|---:|---:|
| Preview | Empty | 1,147,088 | 3,533,738 | 218,896 | 1,859,504 | 18,752 | 55,410,688 |
| Preview | Warm | 1,364,800 | 3,783,239 | 255,312 | 1,822,032 | 19,808 | 64,208,896 |
| Preview | +100 | 1,365,600 | 5,964,804 | 255,568 | 3,907,568 | 31,168 | 162,086,912 |
| Preview | +200 | 1,366,288 | 5,944,842 | 256,080 | 3,906,000 | 32,224 | 168,116,224 |
| SVG | Empty | 585,176 | 2,914,486 | 102,576 | 1,980,048 | 14,528 | 48,431,104 |
| SVG | Warm | 587,056 | 2,929,281 | 103,344 | 1,977,168 | 16,640 | 55,590,912 |
| SVG | +100 | 587,328 | 2,970,774 | 103,184 | 1,976,272 | 17,696 | 175,292,416 |
| SVG | +200 | 587,504 | 2,995,351 | 103,184 | 1,975,744 | 18,224 | 213,516,288 |

Eight seconds after the last readings, another collection yielded the
same heap and buffer counts. Unique resident bytes fell to 127,434,752
for the preview and 109,084,672 for SVG. Process totals include other
allocations and cannot substitute for heap sizes. The preview canvas
was 1088 × 280, at least 1,218,560 backing bytes. The control had no canvas.

## Repeat the comparison

In a prepared `console/` checkout, run each fixture separately or in
two terminals. Open the respective **Repeated checkpoints** and **SVG
control** URLs in separate disposable profiles. Choose **Start memory
checks**, take each reading before continuing, and stop the servers with
Ctrl+C. Keep a consistent viewport. A check fails on changed geometry,
incorrect row or plot counts, a duplicate send, or an incomplete swap.

```sh
ARXWALL_TRAFFIC_QUALIFY=1 sh tools/go.sh test -timeout 15m -run '^TestTrafficQualification$' -count=1 -v ./internal/console
ARXWALL_TRAFFIC_QUALIFY=svg sh tools/go.sh test -timeout 15m -run '^TestTrafficQualification$' -count=1 -v ./internal/console
```

- Firefox 162.0 headless, build 20261202184225, macOS 27.3 arm64,
  1366 × 683 CSS pixels at DPR 1. Each pair ran concurrently in separate
  profiles against the same synthetic 360-frame history. Empty, Warm,
  +100 and +200 correspond to replacements 1, 6, 106 and 206.
- Follow the [Firefox census and collection procedure](traffic-resources-2026-12-13.md#firefox-1620)
  at each pause. The tab total sums the actor's JS objects, strings and
  other bytes. The census counts live objects, scripts, strings and other
  heap entries. The measurements are consecutive, not atomic.
- For allocation detail use the [Firefox memory reporter](https://firefox-source-docs.mozilla.org/performance/memory/memory_reporting.html).
  Match the fixture origin under the explicit top window with its
  `js-zone` identifier. In that process, read used, free and admin under
  `js-main-runtime-gc-buffers` for the same zone. Never aggregate unrelated
  zones. Preserve only numbers. The local test read aggregate counters in
  a disposable Firefox system-context session. No personal profile was used.
- The exact Mozilla build's [zone traversal](https://hg.mozilla.org/releases/mozilla-release/raw-file/5edea51bc9616b29e820e8c724a5b003c1db90c1/js/src/vm/MemoryMetrics.cpp)
  records buffer sizes. Its [tab accounting](https://hg.mozilla.org/releases/mozilla-release/raw-file/5edea51bc9616b29e820e8c724a5b003c1db90c1/js/public/MemoryMetrics.h)
  includes used, free and administrative capacity in Other. The
  [reporter](https://hg.mozilla.org/releases/mozilla-release/raw-file/5edea51bc9616b29e820e8c724a5b003c1db90c1/js/xpconnect/src/XPCJSRuntime.cpp) exposes the
  components separately. They overlap the tab total. Do not sum them again.

Final SHA-256 digests are
`9cd9f4ceb30e97c27a70c25938669d7dca7d10e7ca5db122ececf715da4cde16`
for [console.js](../../../internal/console/assets/console.js) and
`be33d0eeb26da83d49f193143287935d23257bf5e95bc15143292e735b2c5acf`
for the [probe](../../../internal/console/testdata/traffic-browser.js).
