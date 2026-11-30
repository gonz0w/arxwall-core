# Console traffic history component evidence

Date: 2026-10-09. Status: Scoped component qualification; full M1 remains open.
Related: [ADR 0003](../../adr/0003-traffic-history.md),
[Test Design](../../milestones/M1-TDD.md), [sanitized receipt](console-traffic-2026-10-09.json).

## Identified candidates

- Console signed/DCO implementation: `d8f984f0062e1b334fb7969a24386fa2f7afb1e5`.
- Core merged main: `7e4a38dca3818401aed6cb321d991033c1ad2ba7`.
- Independent Conformance source: `3e6902beb1adf019d093ae7f1b7af0d8a7ca5eb9`.
- Go 1.27.1; host darwin/arm64; Python 3.14.7. Native OpenBSD 7.9 AMD64,
  QEMU 11.1.1 TCG, four CPUs and 4096 MiB, no host mounts or guest egress.
- Native pure-Go Console binary SHA-256:
  `022f677c417ed30fa9a13ec0a71567fddc799535e45d3953ef04f03b3c14fe5a`.

The receipt contains exact Console code/assets/vector provenance and Core test
runtime dependency/source closure, VM inputs, kernel/native executable hashes,
required assertion names and isolation outcomes. Sources were committed clean
before qualification and hashes rechecked after execution. Documentation follows
separately; no qualified runtime input changed. The Console PR branches from main
independently of the still-open PF Console increment.

## Passing checks

Foundation check/lint/secrets, fourteen Python regressions, normal and pure-Go
unit/component suites, host race, and OpenBSD cross-build passed. Five-second
selector fuzz runs exercised 479,834 general and 494,923 history mutations. An
extended fifteen-second history-document run exercised 630,297 mutations. These
are bounded host fuzz runs, not native fuzz campaigns or proof of all inputs.

Seven published synthetic history vectors pass through the independent public
HTTP decoder and authenticated HTML view. Tests exercise max uint64 precision,
rational rate calculation, genuine zero, exact source generation/name selection,
reset/identity/timing/collection gaps, hostile text, selector bounds, malformed
continuous claims and unknown future values. Expired/absent/pending requests have
explicit errors, one backend operation and no fallback. The chart draws mean
interval segments and preserves the exact raw values in a semantic table.

All eight native component probe groups passed, with forty-nine required
assertion outcomes: forty-four top-level tests and five fuzz seed runners. Root
refusal is tested separately; unprivileged suites run as nobody using private
IPv4/IPv6 loopback fixtures. The manual synthetic browser-preview test and root
refusals in unprivileged suites are excluded from required component assertions.
Exit zero without named passes, missing probes, failed isolation or changed
qualified source hashes cannot qualify the run. No native packet meter or
inventory-to-chart integration is inferred from synthetic vectors.

All eight existing independent portable composition checks passed with compiled
Core/CLI/Console: bootstrap, backend authority, public pages/CLI, browser selected
facts, CSRF/refresh/logout, Console restart, Core outage/expiry and listener/process
shutdown. This checker does not yet assert history/chart semantics independently.

## Browser and disposal

The Codex in-app browser reviewed the explicitly synthetic loopback preview at
1280×720 and 390×844. Twenty-five rows include twenty-one estimated intervals and
an explicit timeout/recovery gap. The page has no scripts. Desktop/mobile document
widths equal viewport widths; the 1883-pixel table scrolls within a 352-pixel mobile
region. Keyboard navigation reaches View history with visible focus and opens the
native collection-health disclosure. The preview process and tab were closed and
the viewport override reset. This is a scoped light appearance review; dark
appearance, full screen-reader/WCAG and all-browser acceptance remain open.

The VM rejected its bootstrap key after rotation, preserved observation/config/
route/PF/forwarding/service snapshots, shut down, and left the pinned base image
unchanged. Temporary loopback composition processes/listeners were released. No
persistent product service or live gateway/NAS/compute configuration was changed.
Private receipts/output remain ignored; public evidence omits credentials, native
inventories and raw probe streams.

## Remaining work

Independent history conformance, actual OpenBSD inventory-to-chart integration,
HTMX updates, PF rule counters/base-service health, full confinement/startup,
forwarding/failure acceptance and hardware performance remain open. Rates use
non-atomic reads and wall-clock intervals; identity clues cannot prove unobserved
interface lifetime. No enforcement health or production-readiness claim is made.
