# Base-service process observation runtime evidence

Date: 2026-10-10 (America/Denver). Status: bounded native component passed.
Scope: [Core #74](https://github.com/gonz0w/arxwall-core/issues/74), following
reviewed [PR75](https://github.com/gonz0w/arxwall-core/pull/75),
[service packet](../../milestones/M1/services/README.md),
[Test Design](../../milestones/M1/services/TDD.md) and
[services v1](../../contracts/services-v1.md).
[JSON receipt](service-observations-2026-10-10.json) records exact source,
tool/binary/header hashes, patches, test names, outcomes and remaining gates.
Parent Core #42 and M1 remain open.

## Candidate and scope

Signed/DCO native candidate: `f22069ae372ceac509d132cf17aa2d6eb6ceaf93`.
Invocation: `make native-service-observations`. Sources were clean at invocation;
every selected source hash still matched before receipt promotion. Subsequent
evidence/link edits do not change that qualified source closure. The product Go
implementation is unchanged since `65a9823bc6ae705c7d56c050956ea683881e6106`;
follow-ups corrected native test infrastructure and assertions.

The implementation performs the sixth sequential fixed read, `/bin/ps -A -o
state=,ucomm=`, through the existing unprivileged owned-command runner. Its
3-second command deadline and 4-MiB combined output cap share the 15-second
generation budget. Parsing accepts at most 16,384 complete records and 4,096
bytes per line, aggregates exactly 12 allowed names, and discards a failed or
truncated attempt. Cache ownership, freshness and failures remain independent
from other sections. API/CLI requests read cached data only. Health and configured
enablement are always unknown; accounting-name matches do not authenticate a
daemon or establish functionality.

OpenBSD 7.9 AMD64 with patches 001–014, Go 1.27.1/CGo enabled and clang 19.1.7;
QEMU 11.1.1 TCG, four CPUs/4 GiB on ARM64. This is an emulated native OS component
test, not reference-appliance or performance qualification. There are no host
mounts or external egress; loopback SSH uses rotated ephemeral authentication,
and the public bootstrap key was refused. Guest preparation changes only the
disposable fixture before the comparison baseline, including SSH hardening.

The fixed ps executable, kernel and relevant headers are fingerprinted. A bounded
ELF64 audit confirms this guest's `/bin/ps` is AMD64 with neither PT_INTERP nor
DT_NEEDED dependencies. This is test infrastructure, not a product ELF loader or
confinement claim. Primitive interpretation/provenance sources remain in the
[earlier research](services-primitive-2026-10-10.md); that historical receipt is
not promoted to current runtime evidence.

## Executed evidence

The root fixture supervisor first requires no existing `relayd` accounting-name
matches, then starts four owned copies of a synthetic executable: ordinary root,
other-user, stopped root and an unreaped exited child. It checks readiness and
states through KERN_PROC and an unprivileged reader under `stdio ps` with locked
unveil; an undersized kernel read must fail. The product collector and actual
public Core/CLI reads must report four matching processes, one stopped and one
zombie, with health/enablement unknown. No real relayd service is enabled or
controlled. The reader uses UID/GID 32767 with empty supplementary groups. Fixture
processes are killed/reaped after each controlled run.

| Test scope | Actual result |
|---|---|
| SVC-P01 fixed collection, profile/root/OS gates and shared bounds | Collector tests and actual non-root native fixture passed; root collection refused. |
| SVC-P02 complete/invalid formats, exact names, T/Z/suffix/CPU parsing | Native parser suites and host fuzzing passed. Successful complete scans yield all 12 rows; unrelated names stay private. |
| SVC-P03 bounds, denial, deadline/cancellation and owned cleanup | Native runner/parser tests passed, including denied executable, nonzero/noisy/blocked children, complete/over-limit input, direct-child reap and descriptor comparison. |
| SVC-C01 ownership, failure/freshness/pinning, deadline/shutdown and scheduling | All 33 required cache test/fuzz functions passed natively; host race checks passed. |
| SVC-A01 public contract, request rejection, cache and CLI | Four frozen reviewed vectors match actual handler responses. Native management/CLI suites and real foreground Core/CLI composition passed. |
| SVC-A02 Core compatibility | Existing summary/status response shapes and current clients passed unchanged. Older-Core presentation handling remains in the consumer tasks. |
| Scoped preservation/teardown checks | Configuration fingerprints, PF rules, forwarding sysctl values, route topology and accounting-name set unchanged; VM stopped and immutable baseline image verified. |

Eight required native groups passed: 92 named test/fuzz functions and 10
black-box composition assertions. Composition includes authenticated services
API/CLI reads, exact generation pinning, repeated cached sections, caller-selector
rejection, explicit unknown health/enablement, controlled fixture counts, shutdown
and restart expiry. Existing counter/history and interface checks also passed.
Failure/status vectors and collector seams simulate denied/missing/stale cases;
this is not independent Conformance acceptance of every native failure scenario.

The cleanup test compares descriptors before/after 12 owned deadline executions,
including expiration before the first polling event. It checks the actual
negative-group SIGKILL target and that the direct child is already reaped. Other
runner tests check descendant cleanup, lost ownership without signaling a reused
group, sanitized environment/stdin, parent deadline and canceled entry. Native
component tests are not a sustained-load or kernel-uninterruptible-child proof.

Host `make check lint test secrets go-check` passed with 75 Python guard tests,
CGo enabled/disabled Go tests, target cross-builds, all-package race checks and
nine parser/selector fuzz targets. FuzzServices executed 315,828 inputs without a
failure. The actual host foreground Core/CLI probe passed and showed services as
unsupported/missing on macOS. Candidate signatures and author DCO passed. The two credential source/test
fingerprints reuse verified public digests; secret-scanner exceptions require
this exact receipt path and exact digest lines. Regressions still reject real
keys in the receipt and the same digest-shaped lines elsewhere.

## Failed runs and remaining acceptance

Native candidate `65a9823bc6ae705c7d56c050956ea683881e6106` passed startup,
management, collector and parser/runner checks, but the cache suite could not read
its fuzz seed directory from an inherited unreadable root working directory.
The runner now selects the readable observation source directory and has a
regression for that failure. This candidate is not full qualification.

Candidate `47ffe8d9c58ee8bc22af3a992ccad00f70e62990` passed the cache suite and
utility audit but failed the new runner test's `owned timeout failed` assertion.
That test captured identity through a 10-ms polling callback, which can be
skipped when the 40-ms deadline expires first. The passing candidate obtains
identity from the actual owned-group cleanup call, preserves timeout/no-facts/
reap/fd assertions, and adds expiration before the first poll. Both failed runs
passed comparison, teardown and immutable-baseline checks. Private receipts stay
ignored; no arbitrary diagnostics or native inventories are published.

Independent [Conformance #31](https://github.com/gonz0w/arxwall-conformance/issues/31)
and [Console #29](https://github.com/gonz0w/arxwall-console/issues/29) remain open,
including older-Core consumer behavior. Other outstanding gates are complete
functional health/configuration intent, all-daemon functionality, production
confinement/installed startup, sustained churn/maximum kernel population, numeric
RSS/CPU budgets, kernel-uninterruptible child containment, independent forwarding
continuity, reference-appliance hardware and full M1 acceptance. Synthetic parser
maxima are not a native 16,384-process stress experiment. Unchanged forwarding
sysctls and route topology do not establish packet-forwarding continuity.
