# ADR 0015: Jailed one-shot Go/CGo PF rule collector

Status: Proposed implementation component. Date: 2026-10-10.
Related: [worker boundary](0014-pf-rule-worker-boundary.md),
[Test Design](../milestones/M1/pf-go-worker-TDD.md).

## Scope and native startup

Implement an internal one-shot Go collector and its strict private output frame.
Qualify static Go/CGo linking and runtime startup inside the minimal jail from
ADR 0014, with inherited read-only PF descriptor 3. The entry under
`tools/native-go-worker` is a disposable fixed executable, not an installed service,
public CLI or production supervisor. It accepts no options and exactly two fixed
environment entries. The aggregate helper, cache, management API and Console are
unchanged. No new runtime libraries are added; native external linking uses base
libc with `-static`. Qualification requires an AMD64 ELF with load segments and
no interpreter or dynamic segment, then actual startup/read/output inside the jail.

The fixed test supervisor establishes the jail and working directory, removes all
supplementary groups, sets/verifies real/effective/saved UID/GID 32765, strips
inherited descriptors/environment and fixes hard limits before Go starts. Native
profile: OpenBSD 7.9 AMD64, NOFILE 128, CORE 0 and NPROC 32. The worker verifies
release, hard/soft limits and permanent nonzero matching identities independently.
The process limit follows [OpenBSD's per-UID semantics](https://man.openbsd.org/OpenBSD-7.9/getrlimit.2);
this fixture identity must remain exclusive. It is an experimental profile, not
final service-account packaging or a measured appliance performance budget.

`TakeInheritedPFBeforePledge` consumes descriptor 3 once per process under a mutex.
It verifies O_RDONLY, character-device type and a fixed DIOCGETSTATUS read, then
sets close-on-exec. Failure closes the fixed handoff and requires immediate exit;
subsequent attempts are refused without touching a potentially reused descriptor.
No caller selects an FD, path, ioctl or native action. Unsupported hosts return
unavailable and do not operate on descriptor 3. The inherited constructor does
not validate jail ownership/path confinement itself; fixed pre-Go startup remains
its required precondition and production path/race validation remains open.

The collector installs and locks empty unveil, reads bounded main-labelled
counters, closes PF, pledges `stdio`, then encodes sanitized results. Every error
requires immediate process exit and emits no frame. This entry must never run in
Core or HTTP. The unpledged phase retains the residual exposure identified in
ADR 0014; startup confinement does not replace pledge or kernel read-only gates.

## Private frame

One canonical UTF-8 JSON document, without newline:

```json
{"version":1,"rules":{"scope":"main-labelled-only","scanned":0,"counters":[]}}
```

Rows use the reader's fixed native number, label and six unsigned 64-bit counters.
Success preserves an empty array; failures never encode zero/empty facts. Labels
remain descriptive, duplicate labels remain separate numbered rows, numbers can
have holes and are not stable across reloads. Scope is fixed and excludes nested
anchors/unlabelled rules. Bounds remain 4096 scanned rows, 512 labelled rows and
63 UTF-8 bytes per nonempty label without control characters.

Cap the private frame at 512 KiB, below M1's 4 MiB command budget. Worst-case
vectors use 512 rows, maximum uint64 values and 63 characters requiring maximal
JSON HTML escaping. The previous C experiment's 128 KiB ceiling was not a full
counter-frame contract; it remains unchanged as historical architecture evidence.
The new frame uses a pipe, not the existing 256-byte aggregate seqpacket response.

Decode into exact typed integers, validate bounds/ordering/scope/labels, re-encode
and require byte-for-byte equality. This deliberately private canonical contract
rejects duplicate/unknown/missing keys, nulls, alternate number forms, invalid
surrogate escapes, reordered fields, whitespace and trailing data. Empty success
and native failure remain distinct. The decoder accepts complete bytes only; the
supervisor separately enforces EOF, successful exit, deadline and output ceiling.
No caller-authenticated socket or public versioned management contract is added.
Future transport failures need their own explicit status mapping.

## Supervision experiment and remaining risks

The disposable C supervisor runs workers in separate sessions/process groups under
`stdio proc exec`. Its three-second absolute deadline covers output and direct
child exit; EOF alone is insufficient. Overflow/timeout/failing exit kills the
entire owned group, reaps the direct child and waits for group disappearance with
bounded cleanup. It tests an EOF stall, a descendant retaining the pipe after its
parent exits, fork refusal at the hard per-UID process cap, overflow, failing exit,
invalid successful output and recovery with another actual Go worker. The native
Go controller validates the actual canonical result against independent per-number
pfctl before/after bounds and refuses the deliberately emitted malformed fixture.
The C supervisor provides byte/exit limits, not a production JSON parser.

Group termination follows [kill](https://man.openbsd.org/OpenBSD-7.9/kill.2) and
[setsid](https://man.openbsd.org/OpenBSD-7.9/setsid.2). This qualifies ordinary
same-group descendants and interruptible stalls only. A compromised unpledged
worker can signal the same-UID supervisor or move descendants to other groups;
NPROC limits their count but does not establish adversarial descendant containment.
Real kernel hangs, cleanup watchdog failure/recovery, process-flood admission and
single-supervisor ownership remain production design/qualification work. Do not
launch replacement supervisors automatically after unresolved cleanup failure.

Next implement/qualify production startup validation and supervision with the
strict frame, then caller-verified transport, shared cache/API/CLI and Console
rule views. This component neither installs services nor completes M1 acceptance.
