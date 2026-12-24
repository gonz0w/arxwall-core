# Authenticated traffic preview checks

December 13, 2026 · [Core #137](https://github.com/gonz0w/arxwall-core/issues/137)
· [A04–A08](../../../../docs/milestones/M1/traffic-dashboard/TDD.md)

Chrome and Firefox each completed 100 authenticated reloads on the updated
adapter. Both cleared the old chart on 50 temporary failures and restored it
on 50 successful responses. The preview remains off in the shipped Console.

## Reproduce on a disposable host

From `console/`, build the test binary and run it directly so Ctrl+C reaches
the fixture. Use only the generated loopback URL in a temporary browser profile.

```sh
sh tools/go.sh test -run '^TestTrafficPreviewSession$' -count=1 ./internal/console
sh tools/go.sh test -c -o .tools/traffic.test ./internal/console
cd internal/console
ARXWALL_TRAFFIC_SESSION=1 ../../.tools/traffic.test -test.v \
  -test.timeout=25m -test.run '^TestAuthenticatedTrafficBrowser$'
```

1. Sign in with the temporary Console token at the printed file path. Never
   paste the token into a command line, issue or test log. The Console uses
   its normal handler, login, session cookie, CSRF checks, response headers,
   HTMX and HTTP backend client. Only the management data is synthetic.
2. Open `/traffic?interface=flap0` at DPR 1 and wait for one canvas. Evaluate
   [the browser probe](../../../internal/console/testdata/traffic-session.js)
   as an async expression using a local test driver. It runs in the signed-in
   page without serving an extra script. Use one tab at a time. Restart the
   fixture after an interrupted batch to reset the alternating responses.
3. Expect 100 requests, 50 unavailable, 50 recovered and zero CSP events.
   Every pair of clicks on Reload view must produce one pinned request.
   After settlement and two animation frames, check focus, busy state, row
   and chart counts, removal of old content and release of canvas pixels.
4. Use `em0` for 360 samples and `gap0` for 25. At five seconds the first
   estimate is zero in both directions. At 105 seconds there is no estimate.
   Select the first estimate and compare with the source link ending in
   generation `.2`. Row `.1` is the baseline. Reset keeps generation `.25`.
5. Sign out and go Back. Close the temporary browser, interrupt the fixture
   with Ctrl+C before the timeout and check that the token file is gone.
   Remove the temporary test binary.

## Findings

Chrome's fixed-width device emulation changed DPR from 1 to 3 without
delivering resize, media-query change or uPlot density events. A CSS-only
experiment did not retire the canvas. The original adapter allowed a click
through this mismatch. The new check reuses the draw-time scale guard on
pointer movement and click. It preserves the table and static chart without
polling or changing the vendor library. The old canvas can remain visible
until the next interaction or redraw if no event arrives. A full reload can
be necessary to restore enhancement when the library retains the old ratio.

- **Chrome 159.0.8154.59** at 1220 × 750 CSS pixels, DPR 1. With only DPR
  changed to 3, the library still reported 1. Clicking the plot removed
  the canvas, left the URL unchanged and showed the SVG, fallback message
  and 360 rows. With matching ratios, pointer and Enter selected the same
  pinned source. The initial comparison used the baseline link by mistake.
  Repeating against the first interval's right endpoint passed.
- **Firefox 162.0** at 1366 × 683, DPR 1. Native 200% zoom reduced the
  viewport to 683 CSS pixels with no document overflow and one 1294 × 560
  backing canvas. At 240% the SVG and 360 rows remained with no canvas.
  Returning to 100% restored one 1088 × 280 canvas.
- **Fallback** in Chrome at DPR 2 used 708 × 560 backing pixels at 390
  CSS pixels and 2804 × 560 at 1680. Neither widened the document. Blocking
  the adapter or disabling JavaScript left the SVG and 360 rows. Enter
  followed the source link with scripts disabled and retained that fallback.
- **CSP and sessions** in both browsers. The overview blocked deliberate
  inline script, inline style and eval controls under `script-src-elem`,
  `style-src-elem` and `script-src` respectively. Closing tags and Unicode
  round-tripped as inert data with no inline script node. Chrome captured
  CSP events from document start. Firefox counted the swap window and
  deliberate controls only. Sign-out followed by Back returned to login
  without history rows. Revoking a session before reload also returned to
  login in both browsers. Revocation exercises an invalid session, without
  waiting for idle expiry.
- **Server checks** used ten concurrent requests sharing one signed-in
  session. Each read history once. Anonymous, revoked, foreign authority
  and invalid selector requests produced no history reads. Missing and
  expired selections returned 404 and 410 without a replacement chart.
  The fake management endpoint requires its separate bearer credential
  and rejects forwarded browser cookies.

## Evidence limits

Based on Core `dd81108` with this patch on macOS 27.3 arm64, Mac17,7.
Both browsers ran headless with disposable profiles. Gatekeeper and ordinary
deep signature verification accepted Chrome. Strict verification reported
Finder metadata on its read-only image. No browser files or system trust
settings were changed. The Go fixture and checked-in probe are the repeatable
inputs. The local browser drivers were temporary.

SHA-256 prefixes for the final adapter, HTML template, reload script, CSS,
Go fixture and browser probe were `6a59507ad5552983`, `57a0c784f7d022c9`,
`9cd9f4ceb30e97c2`, `9466af62848282e9`, `b6e79a5b70aaa8c6` and
`7004a8e6a7ad163c`. See the [asset inventory](../../../third_party/uplot.json)
for full adapter and vendor hashes.

This session test complements the [lifecycle checks](traffic-lifecycle-2026-12-13.md)
and [Firefox measurements](traffic-firefox-2026-12-13.md). It does not
remeasure heap growth or qualify appliance resources. Safari readings,
human screen-reader feedback, installed OpenBSD evidence and
[independent qualification](https://github.com/gonz0w/arxwall-core/issues/147)
remain open. Keep the enhancement disabled.
