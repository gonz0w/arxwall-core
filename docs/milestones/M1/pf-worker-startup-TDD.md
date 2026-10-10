# PF rule worker startup Test Design

Date: 2026-10-10. Scope: [ADR 0016](../../adr/0016-rule-worker-startup-validation.md).
Requirements: M1-003, M1-007, M1-009. This is pre-runtime startup component
qualification, not service or complete M1 acceptance.

| ID | Exercise | Required result |
|---|---|---|
| RULE-STARTUP-01 | Wrong ancestor/jail/worker ownership, group/special/write/unsearchable-jail modes, ancestor/jail/worker symlinks, hard links, FIFO/directory/missing worker, extra jail name, unsafe/missing/nonempty lock | Immediate refusal; no executable invocation or acquired state; no descriptor growth |
| RULE-STARTUP-02 | Actual static worker; interpreter/dynamic header, out-of-file header offset, wrong machine, invalid entry | Correct static ELF accepted; all modified shapes refused with bounded reads |
| RULE-STARTUP-03 | Another process tries ownership; closes its inherited lock reference; parent still holds; clean parent release; repeated refusals | Nonblocking refusal while owned, child close does not unlock parent, later reacquisition works; all failure paths preserve descriptor count; non-root preparation denied |
| RULE-STARTUP-04 | Original held jail renamed, empty directory installed at old name; validated entry, fixed capability/IDs/limits/env, actual static Go execution | Selected descriptor supplies jail; no outside directory descriptor; canonical frame and exact counters match independent before/after pfctl |
| RULE-STARTUP-05 | Receipt omission/skip/failure and source transfer with missing/symlinked files | Cannot qualify without every exact prior/current outcome; narrow input archive never includes private cache |
| RULE-STARTUP-06 | All binding/helper/rule/C worker/Go worker groups and native snapshots | No regressions, unchanged native PF/config/services/routes/forwarding; source/base/isolation/credential-rotation/teardown checks required |

`make native-worker-startup` builds a signed clean candidate in the disposable
OpenBSD 7.9 AMD64 VM. Unsafe path/ELF fixtures mutate only newly prepared test
files, then restore them; they do not modify native configuration or live systems.
The root fixture has its own 30-second process watchdog and bounded pipe read;
it is not a product supervisor or a three-second production lifecycle claim.
The already qualified Go supervisor retains its independent failure regression
group. Production constants compile independently; only test-variant paths are
executed. Public receipts include whitelisted outcomes and source/binary hashes,
never raw diagnostics or actual counter/inventory values.

Startup signature verification, hostile root/filesystem behavior, production
service packaging, persistent recovery quarantine, adversarial descendant escape,
kernel-hang cleanup, caller transport, public rules/API/Console and full M1
acceptance remain open.
