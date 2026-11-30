# Console base-service process observation component evidence

Date: 2026-10-10. Status: Scoped component qualification; browser/M1 acceptance remains open.
Related: [ADR 0007](../../adr/0007-base-service-observations.md),
[Test Design](../../milestones/M1-TDD.md), [sanitized receipt](console-services-2026-10-10.json),
[Console #29](https://github.com/gonz0w/arxwall-console/issues/29).

Console signed/DCO native candidate is `22928922454fc6b059c23233e0b2ba8bd8a63ad8`;
merged Core baseline is `60aff84e2a01012704baa08be0f4529a3689def4`. Both were clean
before qualification. Source, template, asset, vector and harness hashes match
candidate Git blobs and current files; source closure was rechecked after the run.
This evidence commit changes none of those qualified inputs. Private streams,
credentials, raw diagnostics and native receipts remain ignored.

Go 1.27.1 / Python 3.14.7 run on darwin/arm64. Native compiled consumer binaries
use CGO_ENABLED=0 for OpenBSD 7.9 AMD64, patches 001–014, QEMU 11.1.1 TCG,
four CPUs and 4096 MiB, no host mounts or external test network. This is consumer
qualification against synthetic public responses, not production collector support.

All eight native probe groups pass with 78 mandatory named Test/Fuzz outcomes:
three separate root refusals, 30 Core management outcomes, 21 backend outcomes,
one private-file outcome, 21 authenticated Console outcomes and two command
outcomes. Opt-in browser fixtures are excluded from mandatory assertions.
The new cases consume all four frozen service vectors over actual backend HTTP,
preserve generation selection, distinguish missing from zero and retained facts
from the latest failed attempt, expose exact counts and unknown health/enablement,
reject malformed counts/scope/rows/source intervals, and preserve full-page/manual
fragment parity. Older-Core 404, pending, expiry, authentication and offline states
remove rows without automatic fallback. Invalid selectors, including a bare `?`,
are refused before backend reads. Unfamiliar statuses are escaped and visibly
uncertain. Console performs no native process read or service control.

Foundation, lint, secret scanning, 19 Python regressions, normal/pure-Go Go suites,
OpenBSD cross-builds and host race pass. Six bounded host fuzz runs pass: 1,159
service documents, 407,986 contract selectors, 423,614 history selectors, 297,312
history documents, 353,517 PF documents and 288,527 rule documents. Service fuzz
execution slowed on large mutated JSON seeds; its short passing run is not a
native fuzz campaign or exhaustive input coverage. The final query-marker guard
also passes its focused host race regression and the full native consumer suite.

Synthetic browser review used the Codex in-app browser at 1280×720 and 390×844
in its current light appearance. Twelve rows retain exact numbers and literal
unknowns. Enter on Reload view retains focus/URL and announces completion.
The narrow document remains 390 pixels wide; its labelled, focused table region
is 352 pixels wide around 818 pixels of table content. ArrowRight scrolls within
that region to 40 pixels. Retained generation `.2` shows stale/timeout and separate
successful-fact and latest-attempt intervals. An ordinary expired `.3` navigation
removes the table and offers an explicit current-observation link. Preview processes
and tabs were closed; the viewport override was reset. Initial layout review used
`cdfccbfceb284cc75e3c690d80dfb10f1b27afeb`; retained-selection review used
`e0694c48ee613f85f1510919325322e5bebfb64a`. The latter corrected the synthetic
preview's generation binding; the product's real backend already rejects mismatches.
The final native candidate adds the empty-query-marker refusal without changing
CSS, templates or scripts. Ordinary HTML/link fallback passes component tests.
An engine with JavaScript disabled, dark preference, reduced motion, a complete
screen-reader flow and all-browser acceptance were not executed. Existing shared
CSS supplies those modes, but unchanged CSS alone is not browser acceptance.
Issue #29's complete appearance/accessibility criterion remains unchecked.

An initial native attempt at `e0694c48ee613f85f1510919325322e5bebfb64a` was deliberately
interrupted during boot, before probes, to add the empty-query-marker guard.
The runner's finally path stopped QEMU and verified the immutable image; that
attempt supplies no qualification evidence. The subsequent final candidate passes
all assertions, bootstrap-key rejection, before/after configuration/PF/forwarding/
service snapshots and route topology, VM teardown and immutable baseline checks.
Route reference/use activity is excluded from topology equality. No live fiber
appliance, NAS/compute host, persistent product service or configuration was used.

Independent [Conformance #31](https://github.com/gonz0w/arxwall-conformance/issues/31),
actual native service-to-browser composition, functional health and configured
intent, production confinement/install, independent packet-forwarding continuity,
resource/hardware budgets and full M1 remain open. Process presence does not close
Core's parent service-health requirement or qualify an appliance cutover.
