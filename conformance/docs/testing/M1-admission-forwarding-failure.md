# Interrupted real rule admission during forwarding

Scope: [issue #45](https://github.com/gonz0w/arxwall-conformance/issues/45),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-002/003/004/005/008/009; FAIL-01, PRIV-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01; RL-07/08/09.
Design: [listener operator reconciliation](https://github.com/gonz0w/arxwall-core/blob/main/docs/adr/0019-fixed-rule-listener-dispatch.md),
[listener Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/pf-listener-TDD.md),
[M1 Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/TDD.md).
Related: [idle listener profile](M1-rules-forwarding-failure.md),
[isolated peer fixture](M1-forwarding-peer-fixture.md).

Run `make native-forwarding-admission` from clean committed Core/Conformance
siblings. Reuse the three owned OpenBSD 7.9 AMD64 guests, pinned native CGo Core,
CLI, static Go/CGo worker and fixed static PIE C listener/admission entry. The
production path variants compile only; nothing is installed or enabled. Core/CLI
and the separate owned probe run at UID/GID 65534 with empty supplementary groups.
Only the fixture controller owns root lifecycle/independent native oracle reads.
Public contracts and the standard library are its only imports.

| Stage | Required behavior |
|---|---|
| Ready | Exclusive private Core bootstrap, actual pledged fixed listener/worker, complete four-label/eight-scanned rule API/CLI pages, native inventory/context parity, independent numbered pfctl brackets, credential denials |
| Held admission | Owned permitted probe connects without writing bytes or passing rights; root native inventory finds exactly one actual entry under the owned listener, no worker and exact marked journal; independent fstat proves only descriptors 0–3 with accepted Unix stream at 3, no PF/outside numeric handles |
| Killed | Recheck same entry/marker immediately before SIGKILL/reap of only the independently owned listener; observe known reparented entry alive with marker retained; native three-second admission deadline yields EOF without facts to the owned probe; reap probe and independently verify entry disappearance/no dispatch or worker survivors, marker still retained |
| Stale/outage | Same Core/credential/context and native inventory stay usable; new native-error generation retains complete exact rule facts/scope/scanned count/successful timestamps and pinned API/CLI parity; prior selected generation unchanged; both original streams overlap 32 fresh connections per family before recovery |
| Recovered | Retained endpoint refuses restart; exact owned dead socket, retained marker and no survivors rechecked; remove only socket and prove marked startup still refuses without recreating it; exclusively lock/validate the same existing root-only single-link journal inode, reread exact known byte and recheck no survivors before explicit truncate/fsync; restart same listener/entry/worker, independently bracket native rules without Core restart and preserve selected stale API/CLI facts |
| Finished | 32 recovery connections per family overlap both streams; all 1800 exact echoes on each original connection; same Core/native checks, clean Core/listener/probe exit/reap and private endpoint/state cleanup; 21 preservation comparisons, independent main-PF version continuity and owned VM/listener/image/source cleanup |

The probe requires zero-byte EOF 2.5–5.5 seconds after connection, bracketing
the native three-second admission deadline; early EOF or late cleanup fails.
Native process inventories never authorize signalling a discovered entry/worker
PID. The only injected signal targets the owned listener exec.Cmd. The actual
entry expires naturally; unknown/extra lineage, surviving workers, unexpected
output/capabilities or failure to disappear refuses recovery. Discovery polls
only establish the precondition; a failed injected lifecycle is not retried.
Before death, the latest complete successful rule generation is selected while
admission is held, so an ordinary prior periodic collection cannot substitute
for the facts that the failed read retains.

The root fixture reconciliation is explicit and private. It never creates or
replaces state, accepts corrupt/unknown marker bytes, resets a busy journal or
provisions a product reset endpoint. No-follow open, exclusive nonblocking flock,
root:root regular single-link mode 0600, exact one-byte marker, same device/inode,
repeated absence-of-survivor checks and fsync are mandatory. The idle profile
retains its separate no-reset policy. No automatic product recovery is added.

Schema 7 requires the exact interrupted-real-admission scope and all four strict
receipts/event order, CGo fixture/native static image identity, executable hashes,
source closures, both-family traffic and every preservation/cleanup row. The
fault execution marker follows only a valid completed killed acknowledgement.
Full rule pages and six exact counter strings bracket fixed independent pfctl
reads for rules 4–7; at most four attempts permit ordinary counter churn only.
Original connections require 1800 echoes in 180–240 seconds with three-second
connect/echo limits and a six-minute controller bound. Configuration, routes,
services, neighbours and PF do not change in the measurement window; dispatch
journal/socket changes are owned private helper lifecycle state.

Source closure includes compiled Go/C/H files, transitive Python drivers/tests,
build scripts and toolchain/VM pins. Public evidence allowlists assertions,
booleans/counts/timings and source/native artifact/tool hashes; raw credentials,
PIDs, native inventories, host/socket paths and SSH diagnostics remain private.
Failed attempts retain candidate-bound receipts. Historical faults stay bound
to their original candidates; this profile does not requalify the idle fault or
all broader component suites compiled by the shared bootstrap.

This interrupts **admission before PF opens or a Go worker launches**, while
ordinary successful reads execute the actual worker. Active worker/collector
interruption, hostile/escaped descendants, installed service recovery, power loss,
media/reboot durability, Console/browser acceptance, all PF anchors/tables/states,
NAT/VPN, hardware performance and full M1 remain open. No live lab host changes.
