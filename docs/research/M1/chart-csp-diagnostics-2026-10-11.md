# Chart CSP diagnostics — 2026-10-11

Status: Partial research; strict CSP and named-browser acceptance remain open.
Related: [Console issue #15](https://github.com/gonz0w/arxwall-console/issues/15),
[prior experiment](chart-dependency-2026-10-10.md),
[machine receipt](chart-csp-diagnostics-2026-10-11.json),
[research fixture](../../../tools/chart-csp-spike/README.md),
[Test Design](../../milestones/M1/traffic-dashboard/TDD.md).

## Finding and limits

Both the chart-free baseline and chart page report the same enforced inline
`style-src-elem` event: empty source, line 135, column 93904. Each contains one
unattached 5,201-character stylesheet in an open shadow root whose host is
`codex-browser-sidebar-comments-root`. Its SHA-256 is
`6dc0ad5d4cf7ab8eb20cbc5fb867803f9320a7d6429889324e687d215828185e`;
it includes annotation cursor and interaction-layer selectors. The baseline
serves no inline stylesheet or chart/library asset. The chart's ordinary document
also contains no style element after the experiment.

These observations identify a blocked browser annotation stylesheet and strongly
support it as the cause of the previously unexplained environment event. This is
an inference: the event supplies neither a source stack nor a definitive link to
that shadow node. The fixture does not remove, permit, filter or whitelist it.
Both strict CSP results remain **failed**, preserving every recorded event.

Event delivery phase is separate from causal attribution. This event was
delivered during bootstrap on the baseline and during chart work on the chart
page. CSP violation dispatch is queued, so phase alone cannot attribute it to
the library. See the [W3C CSP3 reporting algorithm](https://www.w3.org/TR/2026/WD-CSP3-20260916/#report-violation),
a Working Draft consulted on this date. The receipt preserves both phases.

## Executed candidate

Signed fixture candidate: `574b07af9852ff2b543a9bba3cf4e0ee78c4d68f`.
The receipt lists all seven selected fixture/source hashes and verifies current
bytes against that commit afterward. The unmodified uPlot 1.6.32 JS/CSS/LICENSE
pins remain those in [ADR 0021](../../adr/0021-traffic-chart-enhancement.md).
The server validates them before opening its loopback listener; no product
dependency, asset, HTTP contract or Console CSP is changed.

The sole controllable browser surface was the Codex in-app browser. Its full
version hints report Chromium/Google Chrome **154.0.8037.57**; the reduced UA alone
says 154.0.0.0. These are browser-advertised values, not an independently inspected
standalone binary. Host: macOS 27.0, Darwin 27.0.0, ARM64; Node 26.8.1; viewport
1,280×720 CSS pixels and DPR 2. Safari, Firefox and standalone Chromium were not
executed. The UA's Safari token does not qualify Safari.

| Exercised check | Result |
|---|---|
| Non-executable template data, init, painted canvas, 640×280 to 320×220 resize | Pass |
| Destroy and 100 create/destroy cycles remove DOM roots | Pass; no heap/listener claim |
| Deliberate eval, inline script and style attribute | Blocked; all three exact enforced control events recorded |
| Bounded event/style capture | Complete for this finite experiment; no overflow/truncation |
| Strict zero-unexpected-violation checks / baseline | Fail; annotation event retained |
| Optional Node research regressions | Three pass: route/header/order boundary, tampered/symlinked pins, early/overflow/shadow diagnostics |
| Required check/lint/test/secrets/go-check | Pass; portable repository evidence only |
| Owned tabs/listeners and selected input/pin preservation | Pass; tabs closed, all three owned research listeners refuse connections |

The synchronous first-party capture script loads before page styles and chart
assets. It records enforcement, source and line/column, separately labels
negative controls, and fingerprints bounded open-shadow styles without retaining
stylesheet bodies in public evidence. The event window is finite; browser work
before handler registration and closed shadow roots remain outside its reach.

## Remaining issue #15 acceptance

Keep both issue criteria unchecked. Repeat the unchanged fixture in actual Safari,
Firefox and a clean standalone Chromium environment, recording full versions,
source hashes, baseline and chart/control outcomes. Resolve any additional event
and establish a clean baseline or definitive environment attribution before a
strict CSP acceptance claim. The current in-app event remains a failed gate.

This receipt covers synthetic research only. Authenticated Console integration,
disjoint interval rendering/selection, actual HTMX swaps and listener/heap cleanup,
accessibility/no-JS/theme behavior, browser/native resource budgets, independent
dual-stack forwarding, appliance and full M1 qualification remain separate.
