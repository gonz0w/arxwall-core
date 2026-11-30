# Console test strategy

Follow Core's M1 Test Design and stable requirement IDs. Verify authenticated
contract consumption, generation consistency, server-side validation/escaping,
credential redaction, CSRF/Host/Origin/session behavior and bounded refresh.

Manually verify keyboard/no-JavaScript operation, light/dark contrast, responsive
tables, reduced motion, stable focus, chart summaries and stale/partial/error
states. Record exact Safari/Firefox/Chromium versions at acceptance. Automated
checks alone do not establish WCAG conformance. No UI test may bypass Core
contracts or use actual gateway configuration/traffic as a fixture.

For sign-in recovery, open the login page in two tabs under the same browser
profile. Submit the older form. It should return HTTP 403 and offer **Open a
new sign-in form**. Follow that link and sign in successfully. To check reload
recovery, open an authenticated view, switch the browser network offline and
activate **Reload view** by keyboard. The displayed observation should remain
visible, the busy state should clear, and the status region should announce
the failure. Restore the connection and retry. Verify that focus and the
selected URL survive a successful reload.

Later M3/M7 setup acceptance follows Core's `docs/product/base-profile.md` and
BASE-14: guided/no-JS and expert/CLI flows use the same profile, show subnet and
VLAN conflicts, disclose missing DMZ connectivity, and preserve unique credential
setup, access review and independent recovery. Verify external DNS selection does
not imply silent public fallback. Native outcomes require Conformance evidence.
