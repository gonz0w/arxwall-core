# M1 fixed rule supervision evidence, 2026-10-10

Status: Foreground one-shot component qualified; service and transport remain open.
Candidate: `de214a77ac889770ac5f799096426f487f47a522`, signed clean execution tree.
Receipt: [sanitized machine-readable evidence](pf-supervision-2026-10-10.json).
Design: [ADR 0017](../../adr/0017-fixed-rule-worker-supervision.md) and
[Test Design](../../milestones/M1/pf-supervision-TDD.md).

The fixed base-libc launcher and static dual-role Go/CGo image ran through the
validated disposable jail, fixed descriptors/environment, permanent dropped IDs,
empty groups and hard resource limits. Actual canonical PF counters matched
independent numbered pfctl reads before/after, including duplicate/spaced labels
and nonzero controlled traffic. Only the disposable-path launcher executed;
the production-path variant compiled with native warnings as errors.

| Exercise | Actual result |
|---|---|
| Fixed entry | Normal product image produced exact native facts; extra launcher argument refused without facts |
| EOF without exit | Closed stdout with live direct child timed out, was killed/reaped and emitted no facts |
| Retained output | Exited parent with descendant retaining stdout/PF timed out; owned group disappeared |
| Output bound | Flood beyond 512 KiB refused with limit outcome and no facts |
| Exit/frame | Complete canonical frame with failed exit and successful malformed frame both refused without facts |
| Closed-output descendant | Successful fixture parent with descendant holding PF but closing stdout accepted its synthetic empty frame only after group cleanup |
| Process cap | Fork fixture emitted its synthetic canonical result only after EAGAIN; all same-group children resolved before acceptance |
| Recovery | Independent root process inventory found no dedicated UID survivors after every case; explicit controlled fresh launch acquired ownership and again matched actual counters |
| Signal profile | Independent base-libc assertion verified application sigaction refusal for reserved SIGTHR; child handoff preserved it |
| Lifecycle | Injected preparation, worker, closure, pledge and frame failures emitted no facts; portable concurrent entry allowed one attempt only |

All eight required native groups passed, including the seven prior binding/helper/
read-only/rule/C-worker/Go-worker/startup groups. Source closure matched the signed
candidate and stayed unchanged through teardown. Selected source, native binary,
kernel/header and command hashes are retained. The first candidate's normal
foreground launch failed with worker-exit outcome 74; it is explicitly excluded.
The corrected candidate above is the completed qualification result.

Host repository/lint/secrets gates, 59 Python regressions, Go format/vet/unit/
CGo-disabled/cross builds and whole-suite race passed. All eight bounded parser/
contract fuzz targets passed on unchanged parser sources. Native compilation used
Go 1.27.1 and base clang 19.1.7 on the recorded OpenBSD 7.9 AMD64 TCG profile.
Host checks and emulated functional results do not prove hardware performance.

Native config/PF rules/forwarding/services and route topology remained unchanged;
activity counters can change. Temporary fixture-jail replacement occurred only
between resolved foreground launches under the root controller. Credentials were
rotated/refused, the disposable VM was torn down, and the pinned base image stayed
unchanged. No live gateway, NAS or compute resource was accessed. Public receipts
contain whitelisted results/hashes, without raw diagnostics or native counters.

## Remaining scope

No installed service, listener, caller-verified rule transport, Core/cache/API/CLI/
Console integration, rule history or nested-anchor traversal is selected. A
long-lived broker, exclusive identity provisioning and quarantine/recovery policy
remain separate work. Existing aggregate-helper promises remain unchanged.

The broader pre-pledge worker can create sockets, signal its same-UID supervisor
or escape its group. Chroot/unveil and experimental per-UID NPROC 32 do not prove
adversarial containment. Only ordinary interruptible stalls and owned groups were
qualified. Uninterruptible kernel hangs, scheduler failure, escaped descendants
and fatal-watchdog recovery remain unqualified. Process death releases flock but
does not prove survivors gone: no automatic replacement after unresolved cleanup.
Root/immutable running jail and lock are trusted. Current errata, independent
forwarding continuity, real hardware budgets and complete M1 acceptance remain open.
