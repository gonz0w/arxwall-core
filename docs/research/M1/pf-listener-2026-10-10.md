# M1 fixed rule listener evidence, 2026-10-10

Status: Foreground listener component qualified; installed service and public integration remain open.
Candidate: `924765c509866930b0a4e02abfc616e7dc6b81e5`, SSH-signed clean execution tree.
Receipt: [sanitized machine-readable evidence](pf-listener-2026-10-10.json).
Design: [ADR 0019](../../adr/0019-fixed-rule-listener-dispatch.md) and
[Test Design](../../milestones/M1/pf-listener-TDD.md).

The fixed base-C foreground listener created the validated root:65534 socket,
pledged its persistent parent and dispatched one fresh static connected entry at
a time. Two overlapping permitted callers completed eight actual labelled PF
reads through the existing Go/CGo supervisor. Every result matched independent
numbered PF counter bounds, and the dedicated worker identity had no survivors.
Only literal disposable paths executed; production variants compiled as static
AMD64 PIE executables without an interpreter or library dependencies, with native
warnings treated as errors. No service was installed.

| Exercise | Actual result |
| --- | --- |
| Namespace and ownership | Unsafe paths, existing socket entries, invalid/non-PIE child images, interpreter/library dependencies, malformed relocation bounds and nonempty/corrupt state refused without replacement |
| Lifetime exclusivity | Second listener refused; idle graceful stop left empty state and the existing socket, which a fresh start refused |
| Persistent parent | Independent process/FD inventory found the pledged parent with only null stdio, state and listener descriptors; no PF capability |
| Peer refusal | Wrong UID and wrong GID reached kernel credential checks through deliberately permissive fixture permissions; no state marker or child dispatch |
| Serialized actual reads | Overlapping callers acquired independently checked counters with at most one dispatched child; state cleared only after successful reap |
| Failed admission/worker | Invalid requests, supplied rights, stalled requests, failed child and failed supervised worker emitted no facts and retained the marker |
| Parent timeout | Held direct child reached the twelve-second deadline; bounded kill/reap ended the listener with its marker retained |
| Active graceful stop | Delayed successful read completed, child reaped and state cleared before parent exit; fresh exec used the fixed descriptor/identity/limit/environment profile |
| Parent death | SIGKILL left the marker with a live held child; restart refused even after socket removal; explicit fixture reconciliation preceded a fresh successful start |

All ten required native probe groups passed, including all nine prior binding,
helper, read-only descriptor, rule, C-worker, Go-worker, startup, supervision and
connected-transport groups. Named listener tests and all seven assertions were
required. All 102 source inputs matched the signed candidate and remained unchanged
through teardown; native binaries, headers and commands are hashed in the receipt.
No raw counter or process/configuration diagnostic dumps are published.

Host repository/lint/secrets gates, 64 Python regressions, Go format/vet/unit,
CGo-disabled/cross builds, whole-suite race and all eight bounded parser/contract
fuzz targets passed. Go 1.27.1 and base clang 19.1.7 ran on the recorded OpenBSD
7.9 AMD64 TCG profile. Native configuration, PF rules, forwarding, services and
route topology comparisons remained unchanged after fixture preparation. Credentials
were rotated/refused, the VM was torn down and its pinned base image stayed unchanged.
No live gateway, NAS or compute resource was accessed.

The initial candidate `969d327985aa5b58e81c6583951911abf34939ca` was interrupted
before qualification after review identified OpenBSD directory-group inheritance
and the need for wrong-peer tests to pass directory permission checks. It is not
qualified evidence. Candidate `b394f54f2c91d52090c8b28a127a303e662ae0aa` then failed
the binary-shape gate before probes because the C compiler produced static PIE
metadata, which the reused Go ELF profile refused. The final candidate keeps
static C PIE with a separate bounded relocation/dependency profile and retains
the previous strict Go ET_EXEC checks. Candidate `4742e2fe7696b6e27932c081b6785109f310673a`
passed all nine previous groups but failed the listener startup tests because FD
normalization replaced the held socket-directory descriptor. Candidate
`e9e566b874b64871132f621efcc7ac4711eae5ce` preserved that handle and passed namespace
and interlock tests, but failed the inventory assertion because the test omitted
fstat's socket-FD `*` suffix. A separate disposable 7.9 probe confirmed precisely
FDs 0–3 and socket `4*`; the final candidate checks that exact profile, refuses
extra/unknown descriptors and completed the full native gate.

## Remaining scope

This is an explicitly started foreground component. Production paths/accounts,
installed service, Core/cache/API/CLI/Console rule integration and complete M1
acceptance remain open. Aggregate-helper promises and public contracts are unchanged.
Socket cleanup and state reset require explicit root operator reconciliation;
there is no reset endpoint or automatic replacement/recovery loop.

The synced marker establishes ordering against recorded process-death fixtures,
not power-loss, media-error, boot or uninterruptible-kernel-hang recovery. Parent
timeout signalling cannot prove cleanup of separately grouped or escaped workers.
Trusted root/filesystems and immutable running executable/jail/state inodes remain
assumptions; pledge/unveil do not qualify hostile-root containment. A permitted
client can deliberately cause conservative fail-stop, and valid completed facts
may precede a later listener/state failure. Fact freshness and current service
readiness remain distinct. NPROC 32 is an experimental per-UID cap, not a hardware
performance or memory/CPU guarantee. Nested anchors, stable reload identity,
atomic rule counters/history, current-errata release qualification, independent
forwarding continuity and hardware budgets remain subsequent work.
