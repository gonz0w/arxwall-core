# Measure traffic chart memory in Firefox and Safari

This follows the [lifecycle checks](traffic-lifecycle-2026-12-13.md) for
[#137](https://github.com/gonz0w/arxwall-core/issues/137). On December 13,
2026 the Firefox live heap grew by **792 bytes** across 100 replacements.
Its broader tab JavaScript measurement grew by more than 1 MiB in two
runs. Safari reached every checkpoint, but the run did not provide heap
sizes. Keep the preview off pending review of the difference and the
missing Safari evidence.

## Repeat the check

Use a prepared `console/` checkout. The disposable test serves synthetic
histories on loopback without authentication, native traffic or a new
production route. Close it with Ctrl+C when finished.

```sh
node --test tools/tests/*.test.cjs
ARXWALL_TRAFFIC_QUALIFY=1 sh tools/go.sh test -timeout 15m -run '^TestTrafficQualification$' -count=1 -v ./internal/console
```

Open the **Heap checkpoints** URL ending in `#resources`. Keep the tab
visible. Set the window and inspector size before starting. Record browser
version, CSS viewport and device pixel ratio. Keep the same tab throughout.

- **Safari** — Open Web Inspector, select Timelines and record JavaScript
  Allocations. Select **Start memory checks** once. Read the total sizes of
  the three named [heap snapshots](https://webkit.org/blog/6425/memory-debugging-with-web-inspector/)
  in Web Inspector. Exclude periodic snapshots. If labels or sizes are
  missing, record the gap. A page can request a snapshot without receiving
  its size. Remote automation can remain off.
- **Firefox** — Open the [Memory tool](https://firefox-source-docs.mozilla.org/devtools-user/memory/)
  in a disposable profile. Select **Start memory checks**. At each pause
  collect garbage and save the total heap size for the tab. Select
  **Continue** only after recording the reading. The programmatic run below
  used the tab's DevTools memory actor. Identify the method with each set
  of readings and compare like measurements.
- Record only aggregate numbers and units. Do not commit raw snapshots,
  inspector exports, user profiles or unrelated tab data. Use a fresh page
  if the check fails, the viewport changes or a reading is missing.

| Snapshot | Settled replacements | Expected state |
|---|---:|---|
| Arxwall Empty | 1 | Expired response, no chart, handlers, observer or table rows |
| Arxwall Warm | 6 | Restored history plus two expired/maximum pairs |
| Arxwall After 100 | 106 | Another 50 pairs, same maximum view and backing dimensions |

The chart-free reading includes the loaded scripts. The two maximum views
each have 360 rows and 359 intervals, one plot, one observer and five
adapter handlers. Each step checks for duplicate sends, stale markup,
canvas disposal, focus restoration, script errors and CSP violations.
The page reports counts and dimensions. These cannot certify heap usage.

Compare the live maximum heaps with 16,777,216 bytes and subtract **Warm**
from **After 100** for the 1,048,576-byte growth limit. Using the whole
live page heap for the absolute cap is conservative. Keep the baseline for
context. Do not subtract canvas, process or DOM bytes from a heap reading.
See [A07–A08](../../../../docs/milestones/M1/traffic-dashboard/TDD.md)
and the [budgets](../../../../docs/milestones/M1/traffic-dashboard/PRD.md).

## Firefox 162.0

Headless, 1366 × 683 CSS pixels at DPR 1. The 1088 × 280 canvas requires
at least 1,218,560 bytes at four bytes per pixel. Each series used a fresh
profile, the same served fixture and one tab throughout. The normal
automation context refused navigation to `about:memory`. Measurements
used the Firefox DevTools actor for the synthetic tab over a private
Unix socket. No personal profile or raw heap dump was used.

After each pause, wait one second and call `forceGarbageCollection` and
`forceCycleCollection` twice with 500 ms settling after each pair. For
the second run attach the memory actor before starting and call
`takeCensus` after `measure` and `residentUnique`. Repeat collection and
readings after eight more seconds. Sum the census byte leaves once.
The initial and repeated live heap totals were identical at each stage.

| Live census in bytes | Objects | Scripts | Strings | Other | Total |
|---|---:|---:|---:|---:|---:|
| Empty | 505,672 | 235,456 | 132,584 | 277,960 | 1,151,672 |
| Warm | 640,504 | 235,456 | 200,736 | 292,000 | 1,368,696 |
| After 100 | 641,240 | 235,456 | 200,848 | 291,944 | 1,369,488 |

The census fits both heap budgets. The broader `measure` result below
sums `jsObjectsSize`, `jsStringsSize` and `jsOtherSize`. Process columns
use `residentUnique` for the content process. No estimated canvas bytes
were added to process totals. All values are bytes.

| Stage | First JS total | First process | Repeat JS total after settling | Repeat process after settling |
|---|---:|---:|---:|---:|
| Empty | 3,504,047 | 64,831,488 | 3,534,689 | 64,225,280 |
| Warm | 4,771,649 | 87,375,872 | 4,827,770 | 85,393,408 |
| After 100 | 8,985,360 | 315,473,920 | 6,923,641 | 273,809,408 |

The broader total grew by 4,213,711 and 2,095,871 bytes respectively.
In the repeat, `jsOtherSize` alone rose from 4,137,090 to 6,232,369.
The census and tab reporter measure different sets of allocations.
These numbers do not identify what accounts for the difference or
establish a leak. Investigate engine allocations separately before
accepting that cost. Keep the original limit.

## Safari 27.3

Safari ran at 1512 × 739 CSS pixels and DPR 2 with remote automation
off. A temporary loopback wrapper started the page check and reported
only its checkpoints and dimensions. All three completed. The two
maximum states had 2468 × 560 backing pixels, at least 5,528,320 bytes
per canvas. The page called `console.takeHeapSnapshot` at all three
checkpoints. The browser did not return heap sizes to the page.

The host sampled `ps` RSS for WebKit content processes at each checkpoint.
Two new processes appeared when opening the fixture. Their respective RSS
values in KiB were 178,128 and 57,616 at Empty, 222,240 and 57,616 at Warm,
and 340,448 and 57,536 at After 100. The shared browser had 20 WebKit
content processes. These samples cannot establish which process owned the
tab, its isolated footprint or its JavaScript heap. **Safari remains
unqualified** until the three inspector totals are available.

## Scope and provenance

Client Mac17,7 arm64, macOS 27.3 (26C5047e). Base
`dcd65c482b3161dd7d476435468bcdc7caf69502`. SHA-256 digests of the
[served probe](../../../internal/console/testdata/traffic-browser.js)
and unchanged product scripts follow.

| Input | SHA-256 |
|---|---|
| traffic-browser.js | `c5044d6470782b1bbf9afea3cb87c51907253d3edef3af22b35f1b46d446e471` |
| traffic.js | `d98a62a2e46cf34e1de4d3bd14e8bb7bf3b035dc896aa5d1b0a8a72be7a9fc9e` |
| console.js | `e6afe162faa9e9687a0729ee9bccb5248c3a855ae680f67baf58f446dc1296b4` |

The authenticated Console, native appliance, human accessibility checks and
independent [#147](https://github.com/gonz0w/arxwall-core/issues/147) remain
outside this measurement.
