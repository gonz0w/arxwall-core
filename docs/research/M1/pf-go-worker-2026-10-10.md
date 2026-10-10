# M1 jailed Go/CGo PF rule worker evidence, 2026-10-10

Status: Native one-shot collector component qualified; production broker remains open.
Candidate: `e8865f807a3b3e545813cfdf063849ca91eeac2f`, signed clean execution tree.
Receipt: [sanitized machine-readable evidence](pf-go-worker-2026-10-10.json).
Design: [ADR 0015](../../adr/0015-jailed-go-pf-rule-worker.md) and
[Test Design](../../milestones/M1/pf-go-worker-TDD.md).

The actual Go/CGo executable linked statically against OpenBSD base libc and ran
inside the prepared minimal jail. ELF qualification found AMD64 load segments,
no interpreter and no dynamic segment. The jail contains the static Go worker
and one static C failure executable only; no shared libraries, devices, shell or
configuration. The disposable C supervisor prepared limits, IDs, working directory,
null stdin/stderr, fixed environment and descriptor inheritance before Go startup.
No product supervisor or installed service is supplied at this checkpoint.

The collector consumed fixed inherited descriptor 3 once, verified permanent
unprivileged identities, native release, hard/soft resource limits, O_RDONLY,
character-device type and fixed PF status readability, then set close-on-exec.
It installed/locked empty unveil, read bounded main-labelled rule counters,
closed PF, pledged `stdio` and emitted canonical private JSON. Errors emit no
frame and require immediate exit. The current aggregate helper remains unchanged.

## Actual results

| Exercise | Result |
|---|---|
| Native static Go/CGo startup | Actual collector ran with fixed inherited PF inside the jail, under the three-second supervisor deadline |
| Independent counters | Three labelled main rows with spaced/duplicate labels and exact native numbers matched per-number pfctl before/after bounds; controlled loopback packet count was nonzero |
| Native handoff refusals | Readable non-PF character device, pipe and missing descriptor caused startup failure without facts |
| EOF followed by stalled exit | Supervisor enforced the exit deadline despite closed output, killed and reaped the direct child |
| Descendant retaining PF/output | Parent exited; same-group descendant remained; deadline killed the owned group, reaped the direct child and verified group disappearance |
| Hard process-count cap | Fixed fixture forked until EAGAIN under NPROC 32; bounded group cleanup completed |
| Output/exit failures | More than 512 KiB and nonzero exit were rejected; malformed successful output was refused by the actual Go frame decoder |
| Recovery | A later actual Go collector completed successfully after the failure fixtures |
| Canonical frame vectors | Empty arrays, duplicate labels, native number holes, uint64 maximum/above 2^53 and maximum escaping round-tripped exactly; 512-row worst-case fixture fit the cap |
| Failure/lifecycle vectors | View/read/close/pledge failures attempted closure, kept close before pledge/encoding and emitted no partial frame; oversized row lists were stopped during decoding |
| Native regressions/isolation | Binding/helper/read-only/rule/C-worker suites passed; required source/no-change/isolation comparisons passed |

Six native probe groups passed. Four Go groups recorded 32 top-level test/fuzz
seed runners; two standalone C groups tested descriptor/pledge and prior worker
architecture behavior. Native compilation used pinned Go 1.27.1 and base clang
19.1.7 on OpenBSD 7.9 AMD64. The receipt records the exact signed candidate,
selected source, binaries, kernel/headers and command hashes; selected inputs
matched both the signed execution revision and current inputs.

Host checks passed: foundation/lint/secrets, 55 Python regressions, Go formatting,
vet/unit, CGo-disabled/cross builds, whole-suite race and all eight bounded fuzz
targets. The final bounded decoder change additionally passed Go integration,
focused race and a five-second frame fuzz run with 48,482 executions. These host
checks do not establish native ABI support; the native run above does.

Synthetic rules, loopback traffic and fixture jails were prepared before the
observation baseline. Configuration hashes, PF rules, forwarding settings,
services and route topology stayed unchanged; route activity counters may change.
Bootstrap credentials were rejected after rotation, the VM was disposed and the
pinned base image remained unchanged. No live fiber gateway, NAS or compute
resources were accessed. Raw diagnostics and native inventories remain private.

## Remaining qualification

The fixed disposable supervisor enforces byte/exit/deadline limits; canonical
validation belongs to the Go decoder and native controller. Production startup
ownership/path/symlink/race refusal, a strict production supervision handoff,
single-supervisor lifecycle and caller-verified transport/descriptor admission
remain separate work before cache/API/CLI/Console rule views.

The unpledged read phase retains broader syscall exposure. Chroot/unveil do not
prevent sockets, same-UID signalling or adversarial descendants changing process
groups. The per-UID NPROC cap needs an exclusive identity and does not establish
memory/CPU budgets. Only interruptible stalls and ordinary same-group descendants
were exercised; real kernel hangs, adversarial escape and cleanup-watchdog
recovery remain unqualified. This is not a production containment guarantee.

Rule scope excludes nested anchors and unlabelled rows; numbers are not stable
reload identity and counters are sequential rather than atomic. Native counters
use a small controlled fixture; large-rule and failure-boundary vectors are typed
fixtures. Rule history/reset continuity remains open. The TCG VM (ARM64 host,
four CPUs, 4096 MiB) and recorded patch profile do not establish current errata,
hardware performance, independent forwarding continuity or complete M1 acceptance.
