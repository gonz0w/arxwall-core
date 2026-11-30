# Console labelled rule component evidence

Date: 2026-10-10. Status: Scoped qualification; full M1 remains open.
Related: [ADR 0005](../../adr/0005-labelled-rule-views.md),
[Test Design](../../milestones/M1-TDD.md), [sanitized receipt](console-rules-2026-10-10.json).

Console signed/DCO implementation is `0dca51f6695a0760f1b53733aa28e8d3e9d22a67`;
merged Core baseline is `53f5996813be7e5e889e6f535e9083e01f52db3f`.
Go 1.27.1 and Python 3.14.7 run on darwin/arm64. The disposable native profile is
OpenBSD 7.9 AMD64, QEMU 11.1.1 TCG, four CPUs and 4096 MiB. Both candidates were
clean before qualification. Selected sources, templates, assets, vectors and
provenance match the candidate Git blobs and were rechecked afterward. This
separate evidence commit leaves qualified inputs unchanged. Raw streams,
credentials and private receipts remain ignored.

Foundation/lint/secrets, eighteen Python regressions, normal/pure-Go Go suites,
OpenBSD cross-builds and host race pass. Five bounded five-second host fuzz runs
exercised 428,158 contract selectors, 428,597 history selectors, 40,200 history
documents, 375,172 aggregate PF documents and 286,616 rule documents. These are
bounded host runs, not native fuzz campaigns or proof of every input.

All eight native component probe groups pass, with 68 mandatory named
outcomes. Separate root refusals, unprivileged backend/private-file/Console/command
suites and current Core management suites run inside the disposable guest. The
three opt-in synthetic browser previews are excluded from mandatory assertions.
The new cases consume six pinned public rule vectors and check exact uint64
strings, missing versus empty, known scope/scan counts, duplicate labels and
ordinal holes, malformed/contradictory facts, request/page/cursor binding and
unknown additive statuses. Authenticated HTML tests use real backend loopback
HTTP, escaped hostile content, generation links, next-page and expiry behavior,
invalid-selector and authentication refusal, distinct fact/attempt intervals,
and equivalent full/manual workspace responses.

The temporary synthetic browser fixture executes the existing pinned local
scripts. In the Codex in-app browser at 1280 by 720, six maximum uint64 values
remain exact text and the hostile label remains plain text. Enter on Reload view
announces completion, retains focus and keeps the selected URL. Ordinary Next
page opens ordinal 4 with the duplicate label, explicit stale/timeout context and
no further-page link. At 390 by 844 in the current light appearance, document
width remains 390; the 352-pixel table region contains its 1270-pixel content.
Keyboard horizontal scrolling moves inside that labelled, visibly focused region.
A selected generation subsequently expires on manual reload: the exact-value
table disappears, the selected URL/focus remain and the current-observation link
is explicit. Preview process/tab closed and the viewport override was reset.
These are synthetic layout checks. An engine with JavaScript disabled, dark
appearance, reduced motion, transport loss, full screen-reader and all-browser
acceptance were not exercised in this run. Ordinary HTML/link fallback is covered
by HTTP tests.

Bootstrap-key rejection, scoped before/after native configuration/PF/forwarding/
service snapshots and route topology, VM teardown and base-image comparison pass.
No live fiber gateway, NAS/compute service or persistent product service was used.
Production paths are not installed or exercised by this consumer component run.
Core's previous native rule qualification is separate evidence; this run tests
consumer components against synthetic public responses. Actual native labelled
rule-to-browser composition, independent rule Conformance, forwarding continuity,
privilege packaging/confinement, base-service health and hardware/performance
budgets remain open. This receipt does not complete M1 or qualify appliance use.
