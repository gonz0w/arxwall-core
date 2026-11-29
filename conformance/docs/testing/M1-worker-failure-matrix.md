# Independent fixed worker failure qualification

This consolidated deliverable advances [Conformance #17](https://github.com/gonz0w/arxwall-conformance/issues/17)
and [Core #43](https://github.com/gonz0w/arxwall-core/issues/43). It applies M1
FAIL-01, PRIV-01, LIMIT-01 and BUILD-01 and the reviewed
[fixed supervision design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/pf-supervision-TDD.md).
It adds no product behavior, contract, dependency or installed service.

## One matrix, one deliverable

`make native-rules` prepares the existing disposable static launcher, actual
Go/CGo worker and seven build-time failure images. Preparation may use Core's
fixture builder; assertions do not import or run Core's component test results.
The independent root controller has one explicit `--disposable` switch, fixed
paths and no caller-selected image, command, PID or signal option. Wrong authority,
missing consent, unknown flags and extra arguments must refuse without facts.

All fixture inputs and containing directories must be root-owned and safe;
images are regular, singly linked 0555 files. Native preparation hashes the
executed images, launcher, libraries and headers. The controller requires the
initial jail image to equal the normal worker, freezes all seven source hashes
and rechecks each before replacement. Images are replaced only after independently
observed absence of reserved real/effective UID/GID 32765.

| Fixed image | Required independent result |
|---|---|
| Actual worker before failures | Canonical complete frame, five scanned rules and three labelled rows within independent numbered `pfctl` counter brackets |
| Closed stdout then stall | Exit 72, empty output, at least 2.5 seconds and less than nine seconds |
| Exited parent, output-holding descendant | Same timeout result; no reserved-identity survivor |
| Output beyond 512 KiB | Exit 73, no accepted output |
| Complete synthetic frame then failed exit | Exit 74, no accepted output |
| Successful exit with malformed frame | Exit 75, no accepted output |
| Successful parent with closed-output descendant | Exact synthetic empty frame and exit zero, accepted only after cleanup |
| Fork until the fixed process cap refuses | Same exact synthetic result and cleanup; fixture source emits success only for EAGAIN |
| Recovery after every case | Explicit normal-image restoration, exact complete native counter bracket and empty reserved identity |
| Final state | Original jail-image hash restored and reserved identity absent |

The [OpenBSD ps manual](https://man.openbsd.org/ps.1) defines the numeric real
and effective identity columns. Malformed, duplicate, oversized or noncanonical
inventory rows fail closed. Inventory authorizes no signalling. The controller
waits for actual output EOF and owned launcher reaping, then independently checks
identity cleanup before accepting the result. A timeout/cancel signals only its
owned launcher handle; unresolved worker processes abort the profile and are
reconciled by owned disposable VM teardown, never PID discovery. Failed injected
outcomes are not retried. Bounded observation polling only waits for cleanup.

Synthetic empty frames in the two descendant fixtures are not native PF facts.
Each subsequent normal read must independently recover real counters. This
qualifies fixed finite failure/cleanup/relaunch behavior, not exact peak process
counts, emission-time cleanup ordering, arbitrary escaped identities or complete
adversarial confinement. It does not exercise an active PF ioctl interruption,
listener dispatch kill, public cache failure propagation, dual-stack forwarding,
sustained resource budgets, installed-service recovery or full M1 acceptance.

## Receipt and preservation

The wider native receipt has a distinct worker-failure-and-rule kind and requires
all ten ordered worker checks, four real authority/argument refusals and exact
normal-image restoration. Every existing ordinary/rule composition, counter
oracle, source closure, snapshot, bootstrap, base image and owned VM teardown
gate remains mandatory. Historical rule receipts retain their original scope.

Run `make check lint test secrets go-check go-race go-fuzz`, then qualify clean
signed Core/Console/Conformance candidates on the owned OpenBSD 7.9 AMD64 fixture.
Portable vectors reject incorrect exit/frame/timing/identity results and altered
receipts. Portable checks and cross-builds do not establish native behavior.
Publish only named results, selected hashes and sanitized evidence. Raw process
rows, private inventory, credentials and logs remain outside Git.

The [2026-10-13 native evidence](../research/M1/worker-failure-conformance-2026-10-13.md)
records the passing executed matrix and remaining broader gates.
