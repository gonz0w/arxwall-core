# Native counter command failure Test Design

Date: 2026-10-12. Status: implementation candidate for Conformance #65.
Traceability: M1-002/003/005/007/008/009; FAIL-01, LIMIT-01, COUNTER-01,
CONTRACT-01, NOCHANGE-01 and BUILD-01. Parent Conformance #15; contributes to
Core #43 without closing either broader acceptance gate.

This extends the [native history profile](M1-native-history-failures.md) with
three fixed private-jail wrapper faults. Actual copied OpenBSD netstat emits its
counter rows and exits successfully; the wrapper reaps it before the fault.
`stdout-limit` writes a fixed 8 MiB of x bytes to stdout. `stderr-limit` writes
that same bounded payload to stderr after the genuine stdout prefix. `nonzero`
exits 42 after the genuine prefix. Interrupted writes retry only EINTR and stop
on error/closed reader; no arbitrary size, payload, descriptor or command is
accepted. The three table-zero route arguments continue directly to native
netstat. Guest/base binaries, kernel counters, clocks and configuration are not
changed by these faults. These are test seams, not naturally occurring kernel
format or device failures.

A root-only fixed preflight enters the owned jail, drops groups and UID/GID to
32767 and invokes the wrapper's fixed counter operation. Before native product
builds, the driver privately verifies each complete native prefix/payload stream
and exit code; payload size is exactly 8 MiB in the selected stream. Wrong-user
and extra-argument preflights refuse execution. Only a mandatory boolean is
exported, never private native inventory or payload contents. Mode restoration
runs in a finally block. The wrapper/image/source hashes join the existing
frozen candidate and restoration closure.

The public three-second command deadline and 4 MiB combined output budget own
observable expectations. Each oversized stream must produce `limit-exceeded`,
not timeout/malformed/ready; the unsuccessful command must produce
`native-error`, never accept its valid native prefix. Each selected attempt
must complete within six seconds, allowing native scheduling overhead. Previously
ready raw rows, fact intervals/counts and their selected source remain exact.
Interface facts stay available; each selected lo0 history point records the
actual failed attempt interval/status with null totals/delta and
`counter-unavailable`. Selected API, original-JSON CLI and compiled Console
full/fragment table/source/SVG must agree. Earlier selected windows remain
immutable under read-time freshness projection.

After each new fault, the checker observes a completed public collection within
a six-second wait, stops only its explicitly owned Core and verifies stopped
UID/GID 32767 plus no direct children through native ps. It then resumes the same
process. A racing collector causes failure rather than a guessed cleanup claim.
No API request is issued while Core is stopped. This does not claim arbitrary
orphan discovery or sustained concurrent-reader/resource qualification.

Recovery uses the existing exact first-publication owned pause, restores only
the fixed copied seam, and brackets real counters with independent getifaddrs.
The first recovered sample must be a baseline/null delta, then exact adjacent
source arithmetic resumes without bridging any failure. The predecessor must
match the explicitly expected fault status: permission-denied at initial startup,
native-error after the final exit-42 case. The independent recovery oracle admits
only declared permission-denied/limit-exceeded/native-error predecessors and
rejects mismatched statuses or a skipped first baseline. All existing history,
ordinary and PF checks remain mandatory, including complete interface/lo0,
configuration/routes/PF/service names, executable/credential/state, owned process/
listener cleanup, bootstrap refusal, VM teardown, base and committed-source gates.

The widened ordered receipt contains 28 checks and a distinct command-failure
kind. Historical 25-check receipts, even retagged, cannot qualify this scope.
Independent component mutations reject substituted status, accepted prefixes,
zero/fabricated rates and excessive intervals. Emission regressions reject
truncation, wrong stream/exit, missing prefix and unknown selectors. Relevant
foundation/Go/race/bounded fuzz gates precede signed frozen native execution.
Native qualification is recorded separately at actual three-repository revisions.

Full M1, unsupported-platform/confinement cases, concurrent helper/read pressure,
sustained resource/hardware/browser/accessibility, genuine nonzero counter reset,
other identity/clock cases and forwarding-fault requalification remain separate.
Products retain their read-only public boundary; no dependency, injection option,
installed service or live gateway/NAS/compute change is introduced.
