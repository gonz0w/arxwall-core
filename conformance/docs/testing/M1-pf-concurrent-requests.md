# M1 independent concurrent aggregate PF requests

Status: scoped native qualification passed at the exact candidates in the
[native evidence](../research/M1/pf-concurrent-request-conformance-2026-10-12.md).
Scope: Conformance #75, bounded child of Core #43, related Conformance #17.
Requirements: M1-003/005/007/009; PRIV-01, PARSE-01, LIMIT-01, CONTRACT-01,
NOCHANGE-01, BUILD-01 in the Core M1 packet and aggregate helper Test Design.

The independent fixed probe runs only on owned disposable OpenBSD 7.9 AMD64 with
real/effective UID/GID 32767 and an exactly empty supplementary group set. It
opens eight Unix seqpacket connections within a single one-second setup budget,
retaining all eight handles before starting any write. Eight goroutines await a
shared release barrier. Four fixed pf-status reads alternate with four fixed
malformed packets: unsupported version, duplicate version, injection-like operation
and empty object. No caller can choose payloads, counts, operations or deadlines.

All eight exchanges share a two-second budget starting at release. Each must write
one complete nonempty record without ancillary data, receive its expected canonical
bounded response and then observe actual server EOF before that same deadline.
A valid read requires version one, ready, exactly enabled bool and uint64 state
count; re-encoding rejects missing/null/extra/duplicate/wrong-type fields and
noncanonical encodings. A denial requires exactly version one and invalid-request,
without PF facts. Counts can legitimately vary across kernel reads; this check
establishes response shape and completion, while the existing independently
bracketed native/public check establishes factual parity. It does not infer absence
of kernel reads from denials or inspect the kernel listen queue.

Ancillary data, truncation, unknown flags, another record, client timeout/error,
early EOF, partial write or wrong response fails. The established native EOF
oracle permits only the receive input flags preserved by OpenBSD, never MSG_EOR.
All eight results are drained before the client closes its handles; a client close
cannot be accepted as server EOF. No active assertion is retried. The outer owned
process has a five-second bound, bounded redacted diagnostics, a separate process
group and a two-second WaitDelay; failed cleanup fails qualification.

Eight cohorts run, for 64 exchanges (32 reads, 32 denials). After every cohort a
healthy authorized fixed native read must succeed and native fstat descriptor slots
must return exactly to baseline within two seconds. Native ps observes the same
owned real/effective UID/GID 32766 helper with no direct children before every
snapshot. The existing three-equal-snapshot baseline remains required. Original
pinned API/CLI/full Console immutable PF facts must remain exact across all cohorts,
with honest read-time freshness. No helper restart occurs during pressure checks.

The added mandatory check is
`pf-helper-concurrent-mixed-requests-closure-and-restoration`, after malformed
vectors and before the original successful selection ages stale. All thirteen
prior checks remain required. The new fourteen-check kind is
`independent-pf-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
Strict receipt version/types/unique keys/exact ordered list/empty diagnostics and
actual controller authority refusals remain mandatory. Historical thirteen-check
receipts keep their original scope; relabelling cannot qualify a partial list.

Host regressions reject substituted frames, missing facts, nulls, duplicates,
overflow, extra fields and wrong statuses. The native owned transport oracle holds
all replies until all eight actual connections and packets have arrived; a serial
request/response implementation cannot pass. Canonical replies/EOF must pass,
while a substituted frame, extra record or withheld server closure fails. This substitute qualifies the
independent oracle; actual product helper composition remains mandatory.

Run `make check lint test secrets go-check go-race go-fuzz`, then freeze all three
clean signed candidates and run `make native-read`. Require all native component
Test/Fuzz seed groups, nineteen ordinary and fourteen PF checks, oracle preflight
and authority refusals, observation/config preservation, bootstrap-key rejection,
owned process/listener cleanup, VM teardown, base-image integrity and unchanged
selected source inputs. Publish sanitized exact-candidate evidence separately.

This changes no product policy/socket/configuration, runtime dependency or installed
service. Only the test-owned disposable guest is used. Finite functional concurrency
is not a sustained flood, slow-client head-of-line/resource-budget benchmark,
worker-interruption or full confinement claim. It does not requalify forwarding
or history-fault profiles, native clock changes, physical hardware or browser
accessibility. Core #43, Conformance #17 and full M1 remain open.
