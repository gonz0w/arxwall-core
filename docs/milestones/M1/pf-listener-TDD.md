# M1 fixed rule listener Test Design

Status: Proposed component gate. Date: 2026-10-10.
Design: [ADR 0019](../../adr/0019-fixed-rule-listener-dispatch.md).

| Requirement | Acceptance |
| --- | --- |
| RL-01 fixed safe namespace | Native refusal fixtures: missing/unsafe/symlinked/group-write socket and state directories, existing regular/symlink/socket entry, missing/unsafe/hard-linked/non-regular state, nonempty/corrupt state and invalid child image refuse before listening; non-PIE/interpreter/library-dependency/dynamic-bounds mutations refused; no entry replaced |
| RL-02 exclusive lifetime | A second listener cannot acquire state ownership; existing/stale socket never replaced; socket/state remain operator-owned after exit |
| RL-03 narrow persistent parent | Static C parent locks unveil and pledge; independent process/descriptor checks show no PF/owner-jail capability in parent; child receives accepted socket only, closes state/listener, fixed fresh exec succeeds under inherited confinement |
| RL-04 actual serial reads | Permitted non-root Go connected client completes repeated and overlapping actual reads; independent PF bounds match; marker is reset only after child success/reap, at most one child dispatch, no worker survivors |
| RL-05 unauthorized refusal | Wrong UID/GID is denied at socket permissions or kernel credentials; deliberately permissive test directory/socket reaches peer check and neither marks state nor launches a child |
| RL-06 graceful stop | Idle SIGTERM exits cleanly; active SIGTERM waits for successful completion then stops; socket remains and state is empty after success |
| RL-07 fail-stop and interlock | Authorized invalid/ancillary/stalled requests, failed worker and dispatch timeout emit no facts; nonempty state persists and subsequent starts refuse even after lock release and socket removal |
| RL-08 interrupted ownership | Kill parent during a held dispatch; state stays nonempty and restart refuses; independent fixture controller reconciles/reaps survivors before explicit reset; no automatic replacement |
| RL-09 bounded failure and no leaks | Repeated successful/refused reads and independent root process/FD checks; static failure child tests twelve-second parent deadline and bounded reap; unknown/nonempty state cannot be treated as ready |
| RL-10 reproducible evidence | Clean signed source; all nine prior native groups plus listener named passes/assertions; native binary/header/source closure and unchanged inputs/base; credential refusal, VM teardown and sanitized receipt |

`make native-rule-listener` compiles production paths but executes only a separate
literal disposable variant. Fixture preparation/reconciliation is test-only root
code, with no live lab network involvement. The native controller supplies
controlled traffic, validates numbered PF counters independently and owns every
fixture process. Failure children and mode/path flags exist only in test binaries.
Persistent marker mutation and socket creation are local helper lifecycle state,
not PF/interface/route/service configuration writes. No system service is enabled.

A timeout or parent kill test does not prove all possible descendants die. It must
show retained interlock/refused restart and independently reconcile the tested
owned processes before continuing. Physical power loss, media error, reboot and
full hostile containment remain unqualified. Named test/assertion omissions,
changed selected inputs or failed/skipped prior gates fail qualification.

The base-C images use the native static PIE profile, with bounded relocation
metadata and no interpreter/library dependency. Host ELF regressions reject
dependency tags, missing termination and malformed bounds. Native mutations
exercise the C startup validator; all prior strict Go ET_EXEC refusals must still
pass. The listener's ELF preflight runs before the expensive cold Go build.
