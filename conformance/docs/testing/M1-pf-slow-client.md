# M1 independent aggregate PF slow-client recovery

Status: scoped native qualification passed at the exact candidates in the
[native evidence](../research/M1/pf-slow-client-conformance-2026-10-13.md).
Scope: Conformance #79, bounded child of Conformance #17, related Core #43.
Requirements: M1-003/005/007/009; PRIV-01, LIMIT-01, CONTRACT-01,
NOCHANGE-01 and BUILD-01 in the Core M1 packet; aggregate helper ADR 0005
and helper Test Design.

The existing helper serializes accepted sessions and allows each a three-second
deadline. This profile qualifies finite recovery with one authorized idle client
and one healthy client waiting behind it. It does not require immediate service
while an accepted idle session holds admission or change the product policy.

The fixed probe runs only on owned disposable OpenBSD 7.9 AMD64 with real and
effective UID/GID 32767 and exactly empty supplementary groups. It opens two Unix
seqpacket connections in a shared one-second setup budget and holds both handles
before writing. The first sends no bytes or rights; the second sends exactly one
fixed pf-status request without ancillary data. Both exchanges share a five-second
budget beginning before the first dial. Neither result closes a client handle
until both results are drained, preventing client closure from supplying EOF.

Idle closure must occur after at least two seconds and before the shared deadline,
without PF facts. The server may send a canonical version-one no-fact timeout
frame first, but must then actually close before the same deadline. EOF requires
zero data/control and only the native receive-input flags, never MSG_EOR. Early
closure, client timeout/error, ancillary, truncation, unknown flags, substituted
facts, duplicate/extra fields, another record or withheld server closure fails.

The healthy exchange requires a complete single-record write and canonical bounded
version-one ready response with exactly enabled bool and uint64 state count,
followed by actual server EOF within that same five-second budget. Counts can
legitimately vary between reads; the mandatory independent native/public bracket
establishes factual parity separately. No active exchange assertion is retried.
The owned child has an eight-second context, separate process group, bounded
redacted diagnostics and two-second WaitDelay. Failed owned cleanup fails the gate.
Existing wrong-peer/malformed/concurrent probe budgets remain unchanged.

Four rounds exercise the actual helper. Each is followed by an authorized healthy
read and exact fstat descriptor-slot restoration within two seconds, with the same
owned childless helper and its independent saved/real/effective IDs, empty groups,
exact pledge and active locked unveil. Original pinned API/CLI/full Console PF
facts remain unchanged with honest read-time freshness. No helper restart occurs
during pressure checks; later explicit recovery remains independently re-baselined.

Owned native substitutes require both actual connections and the healthy packet
before replying, so a serial request/response client cannot pass. A short native
server-side read timeout independently verifies that the first client sent no
bytes. Canonical delayed EOF and timeout-plus-EOF pass. Early idle EOF, a timeout
with false facts, withheld idle EOF and withheld healthy EOF fail. Both client
results drain before fixture handles close; server tasks have bounded deadlines
and completion checks. Substitutes qualify the oracle, while actual product-helper
composition remains mandatory.

The added gate `pf-helper-slow-idle-and-queued-read-closure-and-restoration` follows
mixed concurrent cohorts and precedes successful-selection aging. All fifteen
prior PF checks remain required. The strict sixteen-check kind is
`independent-pf-slow-client-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
Historical receipts retain their original scope/candidates; partial or relabelled
fifteen-check receipts cannot qualify this profile.

Run `make check lint test secrets go-check go-race go-fuzz`, freeze all three clean
signed source closures, and run `make native-read`. Require all independent native
component Test/Fuzz seed groups, nineteen ordinary and sixteen PF checks, existing
kernel/counter oracle preflight and authority refusals, checker/controller refusals,
observation/config preservation, bootstrap rejection, owned process/listener cleanup,
VM teardown, base-image integrity and unchanged selected inputs. Publish sanitized
exact-candidate evidence only after teardown, including failed attempts and limits.

This is finite two-client recovery under the existing serialized policy. It does
not instrument listen-queue occupancy or peak accepted sessions, demonstrate
sustained flood/slow-client availability, RSS/CPU/p95 or hardware budgets, interrupt
active workers, prove exhaustive syscall/ioctl or installed-service confinement,
or requalify forwarding/history/browser/accessibility. Product policy/configuration,
runtime dependencies and installed services are unchanged. Only owned disposable
guests are used; no live gateway/NAS/compute work. Conformance #17, Core #43 and
full M1 keep their broader unchecked criteria.
