# Manual read-only HTMX reload

Status: Implementation candidate. Date: 2026-10-10.
Related: [Test Design](../milestones/M1-TDD.md), Core dependency policy and BSD
Classic baseline. The maintainer selected Go/HTMX in the product requirements.

Add an ordinary Reload view link to each authenticated observation page. Its
href and hx-get preserve the validated path and complete query, including exact
retained generation, opaque cursor and history interface. HTMX replaces only
workspace after an explicit action. Navigation, collection POST and logout stay
ordinary links/forms. Reload never requests collection or retries current facts;
loading current observation is a separate link. No polling or browser history
snapshots are introduced. Without JavaScript the same link loads the full page.

Use one workspace template for both representations. Exact single HX-Request:true
and HX-Target:workspace headers select a fragment after the existing authority,
session and selector checks. They grant no access. Responses remain bounded,
escaped, no-store and carry Vary. Qualified fragments carry X-Arxwall-Fragment;
HTMX swaps only these responses at explicit allowed statuses. History selector validation enforces the
512-byte bound on both incoming and canonical encoded queries before backend
access; Unicode/punctuation expansion cannot produce an over-limit outgoing URL. Expiry, missing
interface, pending observation and Core connection/credential failure replace
old facts with their existing visible errors. Unauthenticated fragment requests
return 401 with a fixed HX-Redirect to login. Boundary/invalid-selector refusals
are never inserted into workspace. Transport/unqualified failures announce that
displayed facts were not updated. No state is inferred from an unsuccessful read.

Pin upstream HTMX 2.0.11 locally, as selected by Core's dependency policy, with
unchanged distribution bytes, SHA-256/SHA-384 provenance and BSD-0-Clause license
in third_party. Verified directly against the tagged upstream distribution and
its published SRI on 2026-10-10. NAS is the design reference; its local asset bytes
are not silently substituted for this verified upstream distribution. This is
the only new runtime dependency; no Go dependency or third-party service is added.
A small first-party script handles status, qualified error swaps and keyboard
focus. HTMX evaluation, script-tag processing, injected indicator styles and
history cache are disabled before initialization via fixed head configuration;
requests remain same-origin and bounded to eight seconds. CSP permits only self
scripts/connections with no inline/eval exception. The authenticated shell loads
both deferred local scripts, HTMX with SRI; login needs neither. Package upgrades
require a new hash/license/security review and behavioral qualification.

Keep a persistent polite status region outside workspace, aria-busy during reads,
a stable reload-link ID and focus restoration without scrolling or stealing
focus from another control. Project CSS provides wrapping controls and a static
busy appearance, with existing light/dark/reduced-motion rules. Server-rendered
charts and exact tables continue to need no JavaScript. Browser-engine review is
scoped evidence, separate from native HTTP/component and full accessibility tests.

Independent Conformance must allow only the exact reviewed script pair in the
head while retaining fact, freshness, chart and hostile-text oracles. Its source
closure must include the script assets, license and pin; it remains an HTTP
consumer and cannot establish executed JavaScript behavior. Automatic refresh,
async collection flows and the complete manual UI matrix remain later work.
