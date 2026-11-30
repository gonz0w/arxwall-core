# Console manual reload component evidence

Date: 2026-10-10. Status: Scoped qualification; full M1 remains open.
Related: [ADR 0004](../../adr/0004-manual-htmx-reload.md),
[Test Design](../../milestones/M1-TDD.md), [sanitized receipt](console-htmx-2026-10-10.json).

Console signed/DCO implementation is `f0f24df3721cc44ce86368a6357149cdc29906b5`;
Core is `7e4a38dca3818401aed6cb321d991033c1ad2ba7`. Go 1.27.1,
Python 3.14.7, host darwin/arm64, native OpenBSD 7.9 AMD64, QEMU 11.1.1 TCG,
four CPUs and 4096 MiB. Candidates were clean before qualification; selected
source/assets/license/provenance hashes were rechecked afterward. Documentation
follows separately without changing qualified inputs. Private receipts and raw
streams remain ignored; public evidence contains hashes and assertion names.

Required foundation/lint/secrets, seventeen Python regressions, normal/pure-Go
Go suites, host race and OpenBSD cross-builds pass. Four five-second host fuzz
runs exercised 348,516 contract selectors, 317,438 history selectors, 166,226
history documents and 247,509 PF documents. These bounded runs are not native
fuzz campaigns or proof of all inputs. Upstream asset/license hashes and template
SRI agree with the explicit pin; no runtime CDN or Go dependency is introduced.
CI fuzzing found a history-query encoding edge case: a valid incoming name could
expand beyond the outgoing request bound. The corrected candidate enforces the
512-byte bound on both representations before backend access. A deterministic
Unicode regression, bounded accepted name and fuzz seed cover the correction.
The native component and paired composition runs were refreshed after this fix.

All eight native component probe groups pass with 58 mandatory named outcomes.
Separate root refusals and unprivileged backend/private-file/Console/command/
Core-management suites run in the disposable guest. The two opt-in synthetic
browser previews are excluded from mandatory native assertions. Added cases
exercise exact full/fragment workspace parity, current/retained/cursor selection,
history expiry without fallback, backend errors and forged/ambiguous HX headers.
They also check sign-in redirection, selector/origin refusals and fixed asset boundaries.
Authority remains independent of presentation headers; failed boundaries perform
no backend read. The browser scripts are embedded but native Go tests do not
execute a browser engine.

The synthetic temporary browser fixture executes the pinned local scripts. Enter
on Reload view performs a fragment swap, announces completion and retains focus
without page navigation. An initially selected history chart becomes a 410
explanation after reload; both SVG and exact-value table disappear, the selected
URL remains, and Load current observation preserves em0. The subsequent current
history reload succeeds. Narrow dark appearance at 390 by 844 has document width
390, wrapping controls and visible keyboard focus. Appearance uses the browser's
current dark preference. HTTP tests verify ordinary GET/form fallback, but an
engine with JavaScript disabled was not exercised in this run. Light appearance,
manual transport-loss, reduced-motion and full screen-reader/all-browser coverage
remain open. The preview process/tab closed and viewport override was reset.

VM bootstrap-key rejection, observation/config/PF/forwarding/service snapshots,
route topology, teardown and base-image comparisons pass. No live fiber gateway,
NAS/compute services or persistent product service were modified. Paired independent
composition is recorded in Conformance's matching manual-enhancement receipt;
component evidence alone does not close native forwarding, privilege packaging,
PF rule counters/base-service health, hardware budgets or full M1 acceptance.
