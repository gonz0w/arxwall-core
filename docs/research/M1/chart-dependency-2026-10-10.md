# Chart dependency research — 2026-10-10

Status: Research only; full CSP/integration acceptance pending.
The [2026-10-11 diagnostics](chart-csp-diagnostics-2026-10-11.md) add early capture
and evidence of a blocked in-app annotation stylesheet. Strict and all-browser
acceptance remain open; the historical failed result below is unchanged.
Related: [ADR 0021](../../adr/0021-traffic-chart-enhancement.md),
[implementation packet](../../milestones/M1/traffic-dashboard/README.md),
[reproducible fixture](../../../tools/chart-csp-spike/README.md),
and [machine receipt](chart-dependency-2026-10-10.json).

The upstream release API identified uPlot 1.6.32, published 2025-03-14, at immutable
commit `e995b061e9fc5476a6d862cd2fb2ebc7452ca012`. Exact JS/CSS/LICENSE hashes are
in ADR 0021 and the receipt; the two assets total 52,938 uncompressed bytes. Source
inspection of pinned `src/dom.js` and `src/uPlot.js` found individual CSSOM style
property writes. That inspection suggests a possible self-only CSP integration;
it does not substitute for browser execution or complete dependency audit.

An OSV package/version query for npm `uplot` 1.6.32 returned no matching advisory
IDs on this date. This names one database/query, not a vulnerability clearance or
claim that all sources/versions are safe. Refresh advisories and review upstream
source/distribution at implementation and release. The exact reviewed bytes stay
in ignored research storage, with the upstream MIT license. No library is added
to Core or Console assets, NOTICE, API or build/runtime requirements by this PR.

## Executed synthetic browser experiment

The loopback first-party research fixture serves the exact current Console CSP:
default none, self-only scripts/connections/styles/images/forms, no base URI or
frame embedding. Non-executable template data decoded successfully; uPlot
initialized and painted a canvas, resized from 640×280 to 320×220 CSS pixels,
destroyed its root, and left no DOM root after 100 create/destroy cycles. These
checks do not measure heap/listener cleanup or real HTMX swaps, and the simple
linear fixture does not validate the proposed disjoint interval renderer.

Deliberate inline script, eval and style-attribute controls were blocked with
their expected violation events. The zero-library-violation check **failed**:
an inline `style-src-elem` violation with empty source and line 135 appeared.
The chart-free baseline under the same policy reported the identical event.
This supports the inference that the violation is independent of chart code;
its exact source remains unidentified. Preserve it as an unresolved baseline
event, do not discard it or report a complete CSP pass. No policy was relaxed.

The machine receipt records browser-advertised Chrome 154.0.0.0 in the Codex
in-app browser, device-pixel ratio 2, host darwin/arm64 and fixture Node 24.19.0. The browser
UA's platform wording is not a host architecture measurement. Exact Safari/
Firefox and independent Chromium distribution acceptance remain unexercised.
Full integration must capture early-load and chart-phase violations separately
and resolve every unexplained event in the actual test environment.

## Boundaries

This research has no backend authority, real counters, authenticated Console,
OpenBSD VM, production fixture, appliance, performance or accessibility claim.
The source-hash receipt identifies the research code, pins and inspected source;
historical Core/Console/Conformance candidates describe starting context only.
Portable repository checks validate the packet/provenance, not chart acceptance.
Owned temporary tabs/servers are closed and loopback shutdown verified after
the experiment. Existing native receipts and their limitations remain unchanged.
