# Isolated chart dependency research

This first-party fixture evaluates the proposed uPlot distribution under the
current Console CSP. It is synthetic, unauthenticated, loopback-only and has no
Core, browser credential or native firewall access. It is not product code or
Console/browser/native acceptance. Node is a host research tool only; this
fixture is outside CI and introduces no product runtime/build dependency.

Download `dist/uPlot.iife.min.js`, `dist/uPlot.min.css` and `LICENSE` from
`https://raw.githubusercontent.com/leeoniya/uPlot/e995b061e9fc5476a6d862cd2fb2ebc7452ca012/`
into an ignored `.tools/chart-csp-spike/` directory. Preserve the upstream MIT
license there. The server refuses nonregular files, wrong sizes or SHA-256 hashes
against [pins](pins.json) before opening a socket. The chart page also uses the
[Console HTMX pin](../../console/third_party/htmx.json) and its local bytes.
No download is automatic.

```sh
node tools/chart-csp-spike/server.cjs .tools/chart-csp-spike
```

Optional research-server regressions use only Node's standard library and the
same ignored pins. They check strict headers, exact routes, early capture order,
Console HTMX config and integrity, inert fragments, shadow-style failures and
refusal of tampered/symlinked assets before a socket opens.

```sh
ARXWALL_CHART_ASSETS=.tools/chart-csp-spike node --test tools/chart-csp-spike/server.test.cjs
```

These checks are outside required CI and do not qualify browser execution.

Open the printed ephemeral `127.0.0.1` origin in an actual browser. Keep the
tab in the foreground until it displays a JSON result for each path.

1. `/baseline` loads neither HTMX nor uPlot. Expect zero events.
2. `/` checks inert template data, painted canvas and resize. It clicks Reload
   view 100 times using HTMX to alternate two fixed fragments. Each swap must
   destroy the chart before removing the old workspace, settle a new workspace
   and mount one chart with the next value. The last chart must resize, paint
   and tear down. Expect only the three enforced eval, inline script and style
   attribute controls.
3. Repeat with `/baseline#shadow-control` and `/#shadow-control`. The opt-in
   synthetic annotation style must trigger an extra enforced `style-src-elem`
   violation on both pages. Expect **both results to fail** and retain that
   event. This does not reproduce any specific extension's code.

Record each page's results, browser/OS/DPR, Node version and fixture/asset
hashes, then close the tab, stop the server with SIGINT and verify it no longer
accepts connections.

Negative control code stays confined to this research fixture. Do not copy its
`new Function` or inline-element insertion into Console. Unknown violations keep
the zero-violation check failed even if the baseline matches. DOM root removal
does not prove absence of detached listeners, bounded heap, authenticated Console
behavior or correct interval plotting. The fixture uses synthetic linear data.

The [implementation packet](../../docs/milestones/M1/traffic-dashboard/README.md)
requires separate actual Console, interval, CSP, all-browser, no-JS, accessibility
and resource evidence. No native VM run is implied by this browser research.

The synchronous local `capture.js` runs before any library/style load. Events
retain delivery phase, directive, blocked value, source, line/column and
whether enforcement occurred. Delivery phase is not causal attribution: a browser
annotation event delivered during chart work remains an environment event.
The result fingerprints bounded inline styles in open shadow roots with SHA-256,
root host, attached-sheet state and annotation-selector clues, without publishing
stylesheet bodies. It does not inspect closed roots or supply a violation stack.
Compare chart-free and chart results; corroboration is an inference, not a
reason to filter an event. Strict success remains false for any unexpected event.

Capture is bounded to 256 events, 5,000 nodes, sixteen style elements and 32,768
characters per style; overflow/truncation prevents success. The observation window
is finite (baseline 500 ms, chart settling plus 200 ms controls/diagnostics), not
continuous monitoring. Browser-advertised full-version hints are recorded when
available; null means unavailable. Safari/Firefox/standalone Chromium distribution
checks require those actual environments, rather than a reduced UA or substitute.
