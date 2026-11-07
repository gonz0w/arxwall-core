# Console ordinary traffic-window evidence

Date: 2026-10-10. Result: scoped native component pass; full M1 stays open.
Related: [ADR0006](../../adr/0006-traffic-window-selection.md),
[Test Design](../../milestones/M1-TDD.md), [sanitized receipt](console-window-2026-10-10.json)
and [Console #14](https://github.com/gonz0w/arxwall-console/issues/14).

Console signed/DCO implementation: `901dd05c63f6ddd9cbb300b9c77d89d29511861a`.
Core candidate: `aa7129bcdeb0d04989e5b6702c7c0a6765bea6ad` (workflow documentation
above the reviewed main runtime; no Core runtime change in this increment).
All 42 Console and 112 Core selected inputs match candidate Git blobs and were
rechecked after qualification. This evidence-only follow-up changes no selected
source, template, asset or fixture. Raw streams and credentials remain ignored.

Required repository checks, 18 Python regressions, normal/pure-Go suites, OpenBSD
cross-builds, host race and six bounded five-second fuzz targets passed. Native
OpenBSD 7.9 AMD64 ran under QEMU 11.1.1 TCG, four CPUs/4096 MiB on ARM64. All eight
component groups and 74 mandatory named outcomes passed, including the five new
window regressions and selector fuzz seeds. Root refusals, unprivileged consumer
suites and Core credential/management assertions remain mandatory. Synthetic
preview cases are excluded; native mutation fuzz campaigns are not claimed.

The new assertions cover exact duration-weighted arithmetic and peaks, totals
above uint64, overlapping clock periods across observed identities, whole versus
partial intervals, clipped SVG geometry, all source rows, canonical/bounded
selectors before reads, pinned links, one public read, full/fragment parity,
missing/expired selection and absence of current fallback. The separate paired
Conformance candidate uses independent public decoder/arithmetic/HTML oracles;
its native composition receipt is recorded in that repository.

Browser layout review used the opt-in synthetic public fixture in the Codex
in-app browser, current light appearance at 1280x720 and 390x844. Ordinary paired
UTC form submission retained the generation; cropped boundary intervals were
excluded from summaries. Manual reload announced selection preservation. Source
detail showed adjacent generations and unavailable rates for a baseline. Reset
removed window/source while preserving interface/generation. Document width was
390px; the 352px labelled keyboard-focusable table contained 2233px of data.
Arrow-key horizontal scrolling remained inside that region. No error/warning
browser logs were observed. The preview process/tab were closed and the viewport
reset. This is synthetic browser behavior, separate from native collected traffic.
An engine with JavaScript disabled, dark/reduced-motion, screen reader and the
full browser matrix were not exercised; ordinary HTML fallback has HTTP tests.

Bootstrap-key rejection, unchanged configuration/PF/forwarding/service snapshots,
unchanged route topology, VM teardown and base-image comparison passed. No live
fiber gateway, NAS/compute service or persistent product installation was used.
Enhanced chart assets/data/CSP, independent forwarding/resource budgets, packaging,
appliance performance and complete M1 acceptance remain open.
