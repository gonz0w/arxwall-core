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
