# Chart CSP in Safari, Firefox and Chromium

On 2026-12-13 the [#138](https://github.com/gonz0w/arxwall-core/issues/138)
research fixture passed in all three standalone browsers under the existing
Console policy. No first-party style violation appeared on the original or
revised pages. Keep the policy and pinned uPlot 1.6.32 bytes unchanged.

## What the comparison showed

The [October run](chart-csp-diagnostics-2026-10-11.md) failed on both the
chart-free page and the chart page. Both contained the same blocked 5,201
character style in the in-app browser's annotation shadow root. Neither page
contained that style in any standalone run. The historical event had no source
stack, so attribution to that annotation layer remains an inference. Both
historical failures stand.

To test that explanation, the new optional `#shadow-control` inserts a known
50-character annotation style into an open shadow root. All three browsers
blocked it on both pages. Each reported one extra enforced inline
`style-src-elem` from `capture.js` line 22. Delivery occurred during bootstrap
on the baseline and during chart initialization on the chart page, even
though the same code caused both. The style had no attached sheet. All six
pages correctly reported **failure**. No event was filtered. The capture
listener also now records a missing source as empty instead of throwing.

## Executed matrix

| Browser on macOS 27.3 arm64 | CSS viewport | DPR | Original baseline / chart | Revised baseline / chart | Revised reloads |
|---|---|---|---|---|---|
| Safari 27.3 (22626.1.17) | 1512 × 739 | 2 | Pass / pass | Pass / pass | 100 |
| Firefox 162.0 | 1366 × 683 | 1 | Pass / pass | Pass / pass | 100 |
| Google Chrome (Chromium 159.0.8154.59) | 756 × 469 | 1 | Pass / pass | Pass / pass | 100 |

The clean baselines produced zero events. Each clean chart page produced
exactly three enforced events, all from the deliberate controls in `probe.js`.
Eval triggered `script-src`, inline script triggered `script-src-elem` and the
style attribute triggered `style-src-attr`. None of the three operations took
effect. Capture stayed within its bounds.

The original fixture at `61c6905579f38c333f34d13d7aaed8250fae4cdb` directly
created and destroyed charts. Candidate `2ed30a5954340b4f4a729ef94ff72c06ea39bb9f`
used the Console's pinned HTMX 2.0.11, integrity attribute and configuration.
Each successful outerHTML swap destroyed the old chart before removal, replaced
the workspace and mounted one chart from alternating template values. Escaped
closing markup stayed inert. Initial and final charts painted and resized from
640 × 280 to 320 × 220. The [machine receipt](chart-csp-browsers-2026-12-13.json)
records the fixture hashes, dependency pins, hardware, checks, style fingerprints
and event coordinates for each pair of pages.

## Reproduction and limits

Follow the [fixture instructions](../../../tools/chart-csp-spike/README.md).
The runs used Node 26.8.1 on loopback. Firefox and Chrome ran headless with
fresh profiles. Safari used the regular app with remote automation off. A
temporary same-origin external script read the displayed JSON, submitted it
to a per-run loopback collector and navigated from the baseline to the chart.
The collector was outside the hashed fixture and used the same CSP. It is
unnecessary when reading the results manually.

This covers the synthetic CSP portion of
[A07](../../milestones/M1/traffic-dashboard/TDD.md) under
[ADR 0021](../../adr/0021-traffic-chart-enhancement.md). The product adapter
and authenticated Console checks remain with
[#137](https://github.com/gonz0w/arxwall-core/issues/137) and
[#147](https://github.com/gonz0w/arxwall-core/issues/147). Still required are
interval and gap selection, keyboard and no-JS fallback, theme changes,
error and cancellation paths, history and logout, listener and heap accounting,
and resource measurements. Manual Safari and screen-reader checks for
[#139](https://github.com/gonz0w/arxwall-core/issues/139) are separate.
No native or release qualification is claimed.
