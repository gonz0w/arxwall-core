# Independent actual ntpd consumer composition evidence

Date: 2026-10-15. Status: Scoped native composition qualification; full M1 open.
Related: [grouped Test Design](../../testing/M1-ntpd-consumer-composition.md),
[sanitized receipt](ntpd-consumer-composition-2026-10-15.json),
[Conformance #95](https://github.com/gonz0w/arxwall-conformance/issues/95) and
[Core #42](https://github.com/gonz0w/arxwall-core/issues/42).

## Executed candidates and independence

Signed/DCO Conformance `8070edcba8e7a3fddf1048d2f8e2976832648836` executes with Core
`211d224c74da5a59ee69a24d17b23df0f2eda845` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199`. All three trees are clean at selection;
all 329 selected source inputs match their exact Git blobs and current files.
The source closure is rechecked after native execution. A later evidence-only
head changes no selected implementation, fixture, harness, regression or pin.
Conformance's SSH signature verifies against the maintainer signing key; upstream
merge identities are separately recorded as source pairs.

Production Core and CLI compile natively with Go 1.27.1 and CGo. The production
reader compiles with base cc and `-static -Wall -Wextra -Werror -O2` against
unmodified authenticated release-pinned private headers. Static PIE dependency
audit passes. Console, standalone independent checker and independent component
suite are host cross-built pure Go, then execute on the native target. Their
cross-builds do not establish native CGo compilation. The profile is the owned
isolated OpenBSD 7.9 AMD64 QEMU 11.1.1 TCG VM, four CPUs, 4096 MiB, patches 001–014.
No runtime dependency or product privilege boundary changes.

The Conformance checker imports no Core/Console package or DTO. It reuses reviewed
bootstrap/build/snapshot infrastructure and independently compiled C status and
kernel/profile observers, not Core's Go composition assertions. The existing real
daemon reports **unsatisfied** for `ntpd.clock-synchronized` through the
production reader. Release-pinned independent native decoder brackets and the
fixed `ntpctl -s status` capture corroborate that predicate. No peer, time, daemon
configuration or native service state is changed to obtain it. Unsynchronized is
a valid unsatisfied local daemon report, not a collection failure or host alarm.

## Grouped success, failure and recovery

All 170 independent Test/Fuzz seed groups, four native startup/management/CLI
prerequisites, unprivileged controller refusal and all nine mandatory composition
groups pass. The owned supervisor starts the reader at root; an independent kernel
observer verifies all six steady IDs 32764, zero groups, exact stdio/unix pledge,
active locked unveil and sole owned PID. It does not independently prove the
unveil rule contents. Core, CLI and Console start at 65534 with no supplementary
groups. Separate generated management/browser credentials remain private and are
removed with their owned state; this shared development identity does not qualify
packaged account separation.

Actual API, CLI and full/fragment Console agree on selected generation, predicate,
scope, freshness, latest collection status and associated original attempt/fact
intervals. All passive services retain unknown health/enablement. Missing/wrong/
browser API credentials and a caller-selected target are refused. Eight concurrent
readers make 64 successful immutable selected reads. This semantic cohort is not
a sustained performance, native request-count or flood-availability benchmark.

SIGSTOP affects only the owned helper. A new shared collection times out, retains
its successful original facts as stale and preserves the older selected success's
own attempt/fact intervals. SIGCONT and a later collection produce ready evidence
with a new successful interval. Kill/reap then yields native-error with the same
stale facts across all consumers. The retained socket refuses an implicit restart.
Only after zero helper census and exact dead endpoint device/inode/owner/group/
mode/link reconciliation does the supervisor explicitly unlink and restart the
same fixed production image. The same Core recovers fresh evidence.

Stopping Core produces a visible Console connection error without facts. Restarting
Core on its owned address while the reader is dead yields missing/native-error/
unknown from its empty cache; API/CLI/full/fragment return generation_expired for
the old selected generation. Reconciled helper restoration lets that same restarted
Core collect a later successful interval with the corroborated original predicate.
All owned products exit/reap, management listeners can rebind, helper census is
zero, the exact dead endpoint is removed and all generated credential/state files
are disposed before native preservation snapshots.

Host foundation/lint/secrets, 84 Python regressions, normal CGo and pure-Go tests,
OpenBSD cross-builds, race and all ten bounded fuzz targets pass. The host Go
sources match the first signed candidate; every selected Go blob is identical
at the corrected native candidate. The harness repair and all 84 Python
regressions receive separate final foundation checks. Exact requested
fuzz durations and execution counts are recorded in the JSON receipt. Negative
controls reject rewritten stale intervals, changed facts/results, old recovery
intervals, unchanged generations, retained root IDs/groups, extra promises,
incomplete/reordered/duplicate stages, false agreement and absent preservation.
Short fuzz runs do not establish exhaustive coverage.

## Preservation and remaining acceptance

Bootstrap-key rejection, config/PF/forwarding state, route topology, passive
process-name set, ntpd config/drift, selected sources and actual native/consumer
images remain unchanged. The preparation-only SSH handshake allowance is 15
seconds without retry; product/probe bounds remain unchanged. Owned VM teardown
and immutable base-image verification pass before the receipt is written. Raw
native diagnostics, captures, topology, credentials and private snapshot hashes
are excluded from this sanitized receipt.

The first candidate passed all nine behavioral groups but failed final image
integrity and remains unqualified. Its harness merged the older pre-build native
capture over the later startup capture. Expected per-path hashes were not saved,
so the exact first-attempt mismatch cannot be established. The corrected signed
candidate records captures in chronological order, allows only an explicitly
recorded /bsd image change between those preparation epochs, refuses other
conflicting images, freezes/verifies the final map before the measured window
and verifies the exact same map after all behavior. A negative regression covers
the overwrite and other-image conflict. The complete fresh native rerun passes;
passing behavior from the first attempt is not promoted. Earlier attempt metadata
remains in the receipt.

Native synchronized/sensor/median branches, credential-matching endpoint
replacement, exhaustive pressure/confinement, installed services/accounts/reboot,
full browser engine/no-JS/keyboard/theme/motion/accessibility, sustained resources/
hardware latency, current-candidate dual-stack forwarding, remaining service
predicates and full M1 remain open. HTTP full/fragment checks do not execute a
browser engine. The live fiber gateway, NAS and compute hosts are untouched.
Historical component, consumer, forwarding and resource receipts keep their
original candidates and qualification scope.
