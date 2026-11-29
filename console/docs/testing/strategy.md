# Console test strategy

Follow Core's M1 Test Design and stable requirement IDs. Verify authenticated
contract consumption, generation consistency, server-side validation/escaping,
credential redaction, CSRF/Host/Origin/session behavior and bounded refresh.

Manually verify keyboard/no-JavaScript operation, light/dark contrast, responsive
tables, reduced motion, stable focus, chart summaries and stale/partial/error
states. Record exact Safari/Firefox/Chromium versions at acceptance. Automated
checks alone do not establish WCAG conformance. No UI test may bypass Core
contracts or use actual gateway configuration/traffic as a fixture.

Later M3/M7 setup acceptance follows Core's `docs/product/base-profile.md` and
BASE-14: guided/no-JS and expert/CLI flows use the same profile, show subnet and
VLAN conflicts, disclose missing DMZ connectivity, and preserve unique credential
setup, access review and independent recovery. Verify external DNS selection does
not imply silent public fallback. Native outcomes require Conformance evidence.
