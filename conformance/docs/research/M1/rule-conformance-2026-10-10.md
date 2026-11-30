# Independent labelled PF rule conformance receipt

Date: 2026-10-10. Result: Scoped native pass. Full M1 acceptance remains open.
The [reviewed JSON receipt](rule-conformance-2026-10-10.json) records exact selected
source/executable hashes, required passes, privilege refusals and comparisons.
Related: [test design](../../testing/M1-rule-composition.md) and
[independence decision](../../decisions/0004-independent-rule-composition.md).

| Candidate | Qualified revision |
|---|---|
| Core | `53f5996813be7e5e889e6f535e9083e01f52db3f` |
| Console | `c0164fcf467ee51c2bedeb0fb8b6ac37a78166a5` |
| Conformance | `b19647b5194cab55186ce80dedfcffb1ca5a8577` |

All selected source bytes matched these Git revisions before/after qualification.
The receipt-only follow-up changes no selected compiled source or fixture.
OpenBSD 7.9 AMD64 ran under QEMU 11.1.1 TCG on ARM64, four virtual CPUs and
4096 MiB, with no host mounts and isolated loopback SSH. Native Go/CGo was 1.27.1;
Console and Conformance used checksum-verified pure-Go cross-builds.

All 26 independent component tests/fuzz seeds, sixteen ordinary composition
checks and nine native rule checks passed. The ordinary checker refused root;
the root rule controller refused unprivileged invocation. Products ran as
UID/GID 65534 with empty supplementary groups and separate disposable credentials.
The actual reviewed static worker was explicitly installed and checksum-verified
before the baseline; parent preparation alone leaves an earlier test worker.
Core's product probes were compiled during fixture preparation but their
assertions were not borrowed or run as Conformance acceptance.

Independent numbered pfctl reads bracketed all six uint64 totals for three
labelled main rules among five scanned rows. Duplicate labels remained distinct
by ordinal and a nested anchor stayed outside the view. API, CLI, full HTML and
qualified fragments matched every selected row, metadata field and limit-one
page. Live as_of/current collecting metadata may change per request; selected
facts and collection times stayed exact. All six published compiled-Console
synthetic vectors and additive/malformed mutations passed separately.

The same Core retained stale facts after listener outage, recovered after explicit
fixture restart and retained failed-dispatch interlock state after the fixed
failing child. Listener restart was refused with exit 70. Core restart invalidated
old generation/cursor selections through API, CLI and the same running Console;
current facts were explicitly missing, with no zero or current-data fallback.
Owned products/listener were reaped and ports released. Configuration, PF rules,
forwarding and service snapshots were unchanged; route topology was unchanged.
Bootstrap-key rejection, complete source receipt, VM teardown and base-image
comparison all passed.

Host foundation/lint/secrets, 17 Python regressions, normal/pure-Go/race Go tests,
OpenBSD cross-builds, four bounded fuzz targets and fourteen portable composition
checks passed. The final host fuzz runs recorded 87,336 envelope, 17 history,
199,250 aggregate PF and 10 rule executions; these are bounded runs, not exhaustive
coverage. Native mutation fuzzing is not claimed.

Earlier candidates `6d81c58`, `df92754` and `194d12c` did not qualify. They exposed
harness readiness/source-closure gaps, native pfctl headings and the inherited
standalone-worker fixture dependency. They remain explicitly excluded in the JSON
receipt. VM/base-image checks passed for those runs; the third also reported a
listener cleanup failure, which prompted preservation of the original failure
stage. Only the revision above supports this complete native pass.

This qualifies read-only disposable rule composition. It does not rerun the
separate seven-check aggregate PF helper group, execute browser JavaScript, prove
accessibility, forwarding continuity, native stress/resource budgets, packaged
startup, appliance performance or full M1 acceptance. No system service was installed and
no live gateway, NAS or compute system was changed.
