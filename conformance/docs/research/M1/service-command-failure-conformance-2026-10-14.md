# Service command failure and native recovery evidence

Date: 2026-10-14, America/Denver. Result: scoped native pass.
[Machine receipt](service-command-failure-conformance-2026-10-14.json),
[Test Design](../../testing/M1-service-command-failures.md),
[Conformance PR #87](https://github.com/gonz0w/arxwall-conformance/pull/87).
This consolidated deliverable advances Conformance #17 and Core #43; both broad
acceptance criteria and complete M1 remain open.

| Repository | Executed candidate | Selected inputs |
|---|---|---|
| Core | `9cb27d09159c24e9177de93d9acbe9642e3e7b96` | 134 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `3ba8b8797ee031b6dd6b8cf885853b03cb3dcc1d` | 130 |

The first signed candidate `541d3f6bf3474e21edf82800ab37219883f5f014` failed
at the service stderr-limit stage after component/ordinary/PF gates and all bounded
fixture preflights passed. The first controller did not distinguish that substep;
no more precise cause is inferred from its receipt. Fixture restoration, source
closure, preservation, VM teardown and base verification passed. A signed repair
spaces explicit refreshes to honor the unchanged public limiter and reports
publication/pinned-read/cleanup/recovery substages separately.

The second signed candidate `799b1c10fa461ff6f7715205f0987f6f6147fa17` still
failed the strict publication oracle at the stdout-limit case; component/ordinary/
PF/preflight/source/preservation/restoration/teardown/base gates passed. The
controller's normal periodic reads could advance the predecessor between its
native bracket and fixture selection. A further signed setup repair selects fresh
bracketed facts immediately before each transition and corroborates an owned idle
Core pause across the mode/permission change. The same strict predicate remains;
fixed diagnostic categories expose no raw rows. The complete fresh qualification
below passed. Both failed candidates remain recorded; no unsupported product
failure cause is inferred from their coarse first publication diagnostics.

Every selected source blob matches its candidate Git revision and current bytes;
source closure passed before/after execution. The evidence-only follow-up changes
no selected source. Candidates were clean and Conformance commits have verified
SSH signatures and author DCO. Historical receipts retain their original scope.

The owned disposable OpenBSD 7.9 AMD64 guest used QEMU 11.1.1 TCG on ARM64, four virtual CPUs and 4096 MiB, isolated loopback SSH and no host mounts.
Native Core/CLI Go 1.27.1/CGo and the guest compiler were used; independent checker
and Console were verified pure-Go cross-builds. Core fixture preparation compiled
its suites but did not execute or borrow their assertions. Native fuzz ran seeds,
not mutation campaigns. This is functional evidence, not hardware performance.

## Grouped result

All 141 independent native Test/Fuzz seed groups, 19 ordinary composition checks,
18 aggregate PF checks and 17 service checks passed. Required host foundation/lint/secret checks, 67 Python
regressions, Go/pure-Go, race, eight bounded fuzz targets and OpenBSD cross-builds
passed. Initial sandboxed host execution could not bind its HTTP fixture; the
required host suites passed with local socket permissions. No test was waived.

The nine service failures cover silent timeout, a valid prefix followed by an
unfamiliar state, execute permission denial, stdout and stderr above the 4 MiB
combined cap, complete actual native ps output followed by exit 71, a truncated
record, 16,385 records and a line above 4,096 bytes. Typed public outcomes were
exactly timeout, malformed-output, permission-denied, limit-exceeded or native-error
as applicable. Synthetic prefixes never supplied expected native facts.

Every case retained all twelve predecessor rows, host-process scope/count and
successful fact times in a later same-context stale generation. The exact failed
attempt was bounded and did not overlap its predecessor; timeout had a two-to-six
second interval. Actual selected API/CLI and the immediate successful predecessor
agreed. The independently owned Core handle was stopped only after observed
completed collection. Actual guest ps corroborated its UID/GID, stopped state
and absence of direct children, followed by a corroborated resume. No discovered
PID conferred signalling authority. Direct-child cleanup does not establish
arbitrary escaped descendant containment or cleanup at the publication instant.

Each vector then recovered through the same Core and credentials using actual
native ps. Independent KERN_PROC snapshots before and after collection agreed
with the selected public counts, including controlled renamed/cross-user/stopped/
zombie fixtures and optional absence. Both the new recovery and retained failed
selection were checked; each next case used that native successful predecessor.
Health and enablement remained unknown; process accounting names establish neither.

Seven bounded fixture emission preflights verified exact controlled bytes/streams/
exits or complete native state rows followed by exit 71. Three wrong fixed-argument
invocations refused with no output. All modes were restored before baseline
comparison. Raw native rows and multi-MiB streams stayed private. The guest's
/bin/ps was never changed; fixture images, jail ps permission/mode and removed
credentials were rechecked. Root/authority refusals, cache eviction/restart,
owned product/fixture cleanup, native configuration/PF/routes/service snapshots,
bootstrap-key rejection, VM teardown and immutable base image all passed.

The complete contemporary aggregate PF profile also passed, including kernel
policy/read-only capability checks, descriptor/caller/malformed/concurrent/slow/
accepted-session recovery and prerequisite resource-meter checks. Numeric meter
calibration/authority gates passed; this supplies no sustained budget verdict.
Exact selected inputs, binaries, native tool/header fingerprints, required outcomes
and preservation comparisons are in the sanitized receipt. Private keys, raw
inventories, process IDs/rows and detailed diagnostics stay ignored.

## Scope

This qualifies a finite passive-service failure and explicit fixture recovery
matrix under the reviewed service boundary. No product commands, public contracts,
native service writes or automatic recovery were added. It does not qualify
functional health/enablement, Console service-browser/accessibility behavior,
every collector status, exhaustive descendant confinement, active rule-worker/
PF ioctl interruption, fault forwarding, sustained CPU/RSS/p95/hardware budgets,
installed services or complete M1 acceptance. Core #42 and the broad native/
stress/forwarding/resource/browser gates remain open.
