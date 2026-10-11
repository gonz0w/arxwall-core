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
against [pins](pins.json) before opening a socket. No download is automatic.

```sh
node tools/chart-csp-spike/server.cjs .tools/chart-csp-spike
```

Optional research-server regressions use only Node's standard library and the
same ignored pins. They check strict headers, exact routes, early capture order,
and refusal of tampered/symlinked assets before a socket opens:

```sh
ARXWALL_CHART_ASSETS=.tools/chart-csp-spike node --test tools/chart-csp-spike/server.test.cjs
```

These checks are outside required CI and do not qualify browser execution.

Open the printed ephemeral `127.0.0.1` URL in an actual browser. `/` runs bounded
initialization, painted-canvas, resize, destruction and 100 create/destroy cycles,
then deliberately blocked eval/inline-script/style-attribute controls. The HTML
page displays the complete result. `/baseline` runs a chart-free control under
the same CSP and records unexpected violations. Record each page's results,
browser/OS/DPR, Node version and fixture/asset hashes, then close the tab and stop
the server with SIGINT; verify it no longer accepts connections.

Negative control code stays confined to this research fixture. Do not copy its
`new Function` or inline-element insertion into Console. Unknown violations keep
the zero-violation check failed even if the baseline matches. DOM root removal
does not prove absence of detached listeners, retained heap, real HTMX lifecycle
or correct interval plotting; the fixture uses simple synthetic linear data.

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
