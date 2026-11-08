# Console service and traffic merge integration evidence

Date: 2026-10-10. Status: Scoped component qualification; full M1 remains open.
Related: [ADR 0006](../../adr/0006-traffic-window-selection.md),
[ADR 0007](../../adr/0007-base-service-observations.md),
[Test Design](../../milestones/M1-TDD.md),
[sanitized receipt](console-services-integration-2026-10-10.json),
[Console #29](https://github.com/gonz0w/arxwall-console/issues/29) and
[PR #30](https://github.com/gonz0w/arxwall-console/pull/30).

The GitHub merge at `ee76dc43e4c6eb4d922368e3620ba251ee99096a` dropped the
service view's literal selector/empty-query-marker guard, its fuzz target and its
README/Test Design entries while incorporating the merged traffic increment.
The existing `TestServicesFailuresQueriesAndAuth` caught the invalid-selector
regression in CI. That merge also lacked its author's required DCO trailer.
It supplies no qualification evidence.

The signed replacement merge `b2b5b4e15cdda02998d3cd638fe668b738253508`
retains both parents and both increments, restores the service guard and its
regression/fuzz coverage, and preserves the traffic selectors and exact summaries.
Merged Core baseline is `60aff84e2a01012704baa08be0f4529a3689def4`.
Both candidates were clean before native qualification. Recorded sources match
candidate Git blobs and current files; source closure was rechecked after the
run. The subsequent evidence commit changes no qualified runtime, template,
asset, vector or native harness inputs.

Foundation checks, lint, secret scanning, 19 Python regressions, normal/pure-Go
Go suites, OpenBSD cross-builds and host race pass. All seven bounded five-second
fuzz targets pass: service documents, traffic-window selectors, contract selectors,
history selectors, history documents, PF documents and rule documents. Exact
execution counts are in the receipt. Large mutated document seeds reduced short
fuzz-run throughput; these passing runs do not establish exhaustive coverage.

Native qualification uses Go 1.27.1 consumer binaries built with CGO_ENABLED=0,
OpenBSD 7.9 AMD64 patches 001–014, QEMU 11.1.1 TCG, four CPUs and 4096 MiB.
There are no host mounts or external test network. All eight probe groups pass
with 84 mandatory named outcomes: separate Core, Console and
command root refusals, Core management and four unprivileged Console suites.
The existing service failure/query cases and traffic selection/summary cases run
against the same combined candidate. Opt-in browser fixtures are excluded.
Bootstrap-key rejection, configuration/PF/forwarding/service preservation,
route topology, VM teardown and immutable baseline checks pass. Route activity
counters are excluded from topology comparison.

These are synthetic public-contract/HTML consumer component tests on the native
target, plus Core management tests. They do not establish actual native
service-to-browser composition, functional health or configured intent,
independent service Conformance, independent packet-forwarding continuity,
hardware/resource budgets or full M1 acceptance. No new browser execution was
performed for this repair. Historical [service](console-services-2026-10-10.md)
and [traffic-window](console-window-2026-10-10.md) browser outcomes retain their
original candidates and limits. Complete dark/reduced-motion/no-JS-engine/
screen-reader coverage remains unchecked in #29. No live fiber appliance,
NAS/compute host, persistent service or native configuration migration was used.
Private streams, keys, diagnostics and full native receipts remain ignored.
