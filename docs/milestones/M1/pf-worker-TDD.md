# PF rule worker architecture Test Design

Date: 2026-10-10. Scope: [ADR 0014](../../adr/0014-pf-rule-worker-boundary.md).

| ID | Exercise | Required result |
|---|---|---|
| WORKER-01 | Pledged supervisor executes fixed static C child with unset execpromises | Child acquires/releases main PF read ticket before its own pledge; parent remains pledged |
| WORKER-02 | Jail, dropped identities and locked parent unveil across exec | All real/effective/saved IDs and no supplementary groups persist; no root regain; jail persists; sentinel demonstrates unveil reset; child establishes empty locked view |
| WORKER-03 | Fixed environment, descriptor inheritance and hard limits | Exactly two environment entries, four initial descriptors; PF is O_RDONLY; no caller/socket/diagnostic input; hard NOFILE 128 and CORE 0 persist |
| WORKER-04 | Child mutation refusal and output transition | DIOCSTOP denied; ticket released; PF closed before stdio pledge and synthetic output |
| WORKER-05 | Interruptible stalled child | Deadline kills and reaps exact child; timeout is distinguished from startup/exit error; no accepted frame |
| WORKER-06 | More than 128 KiB output, failing exit after valid frame, incomplete successful output | Distinct overflow, exit and frame failure outcomes; no accepted facts; subsequent normal worker succeeds |
| WORKER-07 | Existing rule/helper/binding regressions and isolation/source gates | Every required named outcome passes; snapshots/source/base unchanged; rotated bootstrap key rejected; VM torn down |
| WORKER-08 | Missing/failing/native false or malformed receipt | Qualification refused, including missing prior helper/security gates |

The native C experiment uses fixed public test modes, a static child and prepared
root-owned jail only. Host tests cover receipt refusal, not native ABI or runtime.
Require exact signed clean candidate/source/binary/kernel/header hashes and publish
only whitelisted assertions/hashes, never raw logs, inventory or credentials.
No timing/throughput or current errata qualification is inferred from the VM.

Go/CGo static startup, production path/jail validation, actual rule frames, UID
transport, incoming descriptor denial, process-flood admission, real kernel-hang
cleanup, public cache/API/CLI/Console and independent forwarding remain follow-up
work. The proposed three-second production budget is not qualified by this
one-second C fixture. M1 acceptance remains open.
