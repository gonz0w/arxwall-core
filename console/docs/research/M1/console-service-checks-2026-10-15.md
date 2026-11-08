# Named local service-check Console component evidence

Date: 2026-10-15. Status: Scoped component pass; full M1 remains open.
Related: [ADR 0008](../../adr/0008-named-service-checks.md),
[Test Design](../../milestones/M1-TDD.md),
[sanitized receipt](console-service-checks-2026-10-15.json) and
[Console #31](https://github.com/gonz0w/arxwall-console/issues/31).

## Candidate and scope

Executed signed/DCO Console candidate `8e5bf6eba850043123f547b01de47bb3ff764e06` uses Core
`211d224c74da5a59ee69a24d17b23df0f2eda845`. The native harness checks both trees clean before build and
rechecks selected sources after execution. All 52 Console and
133 Core selected inputs match both the named Git blobs and local
files. The later evidence-only commit changes no qualified runtime, template,
asset, fixture or native harness inputs. Console's SSH signature verifies against
the maintainer signing key. The Core merge identity is recorded separately; its
GitHub signature was not locally verified by this component run.

This adds System → Service checks as one independent public-contract consumer.
It preserves the exact ntpd predicate, result, freshness, latest collection and
original fact/attempt times. Unknown future values remain uncertain. Older Core,
pending, expired, malformed, offline and authentication failures never substitute
process presence or perform a native fallback. Full HTML and manual HTMX share
the same workspace. The only collection request remains the existing global
refresh. No daemon control, generic health score, dependency or new authority.

## Checks and native execution

Foundation/lint/secrets, 22 Python regressions, normal CGo and pure-Go suites,
OpenBSD cross-builds and host race pass. All eight five-second fuzz targets pass;
per-target execution counts are in the receipt. The new document target completed
26 executions in this bounded run; short mutation/minimization throughput does
not establish exhaustive parser coverage.

Pure-Go Go 1.27.1 binaries were cross-built on the host, then executed on actual
OpenBSD 7.9 AMD64 in the pinned disposable QEMU 11.1.1 TCG VM (four CPUs, 4096 MiB,
patches 001–014). This is native execution, not a native CGo compilation claim.
All 8 probe groups and 92 mandatory named
outcomes pass: separate Core/Console/command root refusals, Core management and
four unprivileged Console suites. The new published-vector, malformed/future,
selector/auth/error, full/fragment and global-refresh checks are required named
assertions. Opt-in browser previews cannot satisfy native assertions.

The harness includes the current Core named-check Go dependency and both pinned
public vector files in its staging/source closure. It does not execute the ntpd
reader or real synchronization boundary. Existing Core management component
fixtures and synthetic public HTTP are distinct from actual daemon-to-browser
composition.

Bootstrap-key rejection, snapshot preservation, route topology, owned VM teardown
and immutable baseline checks pass. Route activity counters may change; the guard
compares route topology. No host mounts or external test network are
used. The baseline hash and input/binary hashes are in the sanitized receipt;
private streams, credentials and diagnostics remain ignored.

An earlier candidate `efba85e13f0e7a4f477586a60926b76e983b2db6` failed during
staging because an SSH banner exchange exceeded the fixture's five-second
connection allowance. No component probes ran and that attempt is unqualified.
The final harness allows 15 seconds only during preparation, without retry,
and restores the original transport in a finally block. Its success/failure
regression tests pass. A second attempt at `6a33e1525ee673523a46ab16e4d64f3a97d74968` completed staging
but timed out in the pre-test service snapshot; no component probes ran. A separate
diagnostic-only VM isolated `rcctl ls started` exceeding its 60-second budget,
while file/PF/forwarding/route snapshots completed in about 1–3 seconds. That
run is not qualification. Following Core's reviewed passive observation approach,
the final harness takes a bounded `/bin/ps -A -o ucomm=` census and canonicalizes
its name set on the host. A guest sort pipeline is avoided because its own
appearance races the census. It compares process names, not service health or
instance identity. Config/PF/forwarding/route checks remain unchanged; malformed,
missing and changed name snapshots cannot pass. Product deadlines, native probe
budgets and authentication were not relaxed. All preservation comparisons remain
mandatory, including the new explicit passive-snapshot receipt gate.

## Browser review and limits

The synthetic `TestServiceCheckBrowserPreview` was executed in the Codex in-app
browser at the exact executed Console candidate `8e5bf6eba850043123f547b01de47bb3ff764e06`.
Browser runtime, fixture, templates and assets match that candidate’s Git blobs. This fixture uses a synthetic reader
with no browser/backend authority; authenticated public-HTTP behavior is covered
separately by the component tests. Exact browser engine/version was not exposed
by available controls, so broad browser qualification remains open.

Observed: ready synchronization label; retained synchronized result after a
timeout with original facts and newer attempt; keyboard Enter reload preserving
selection and reload-view focus; exactly one workspace after HTMX replacement;
expired generation clearing facts and ordinary current-link recovery. Default
1280-pixel layout and a 390×844 viewport were inspected in the browser-default
light theme. Document width was 390 at the narrow viewport. No console errors or
warnings were captured for those exercised paths; the temporary viewport was
reset and the fixture/browser were stopped afterward.

Dark-mode switching, JavaScript-disabled engine, reduced motion, screen reader,
other browsers and exact engine/version qualification were not executed. Earlier
browser receipts retain their original candidates; they are not upgraded here.
Console #17 and the remaining passive-service #29 browser criteria stay open.

Actual ntpd-to-browser composition, independent named-check Conformance,
installed identities/services/recovery, combined resource/hardware p95 budgets,
packet-forwarding continuity, other service predicates and full M1 remain open.
No live fiber gateway, NAS, compute host or persistent service was changed.
