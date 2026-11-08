# M1 independent rule admission failures

Status: Implemented candidate with [scoped native evidence](../research/M1/rule-admission-failure-conformance-2026-10-14.md) at exact revisions.
Scope: Conformance #17 and Core #43, M1 PRIV-01, FAIL-01, LIMIT-01,
CONTRACT-01, NATIVE-01 and BUILD-01 subsets. Related: Core ADR 0018/0019,
connected transport and listener Test Designs; the existing
[peer denial](M1-rule-peer-denials.md) and
[public worker failure](M1-public-worker-failures.md) matrices.

This grouped deliverable adds eight authorized request failures to `make
native-rules`. It uses an original independent base-C client, with no product
parser import. The fixed root-only disposable fixture permanently drops all
real/effective/saved UID/GIDs to 65534 and clears supplementary groups. It verifies
that authority, the root kernel peer, actual connection and socket access without
changing the production-profile namespace or permissions. Only literal profiles
1–8 and root `preflight`/`rights-preflight` are accepted; no executable/path/PID/request selector.

| Profile | Actual request | Mandatory result |
|---|---|---|
| 1 | Empty write-half EOF | No-fact/no-rights EOF; listener exits 70; retained marker |
| 2 | Version 2 | Same |
| 3 | Duplicate version field | Same |
| 4 | Extra byte after complete request | Same |
| 5 | 129 bytes, beginning with the exact request | Same |
| 6 | Exact request plus one SCM_RIGHTS descriptor | Same |
| 7 | Exact request plus 125 SCM_RIGHTS descriptors | No-fact EOF or explicit ECONNRESET, listener exit/interlock/recovery as above |
| 8 | Exact request without write-half EOF | Same, bounded stall rather than successful admission |

Each nonempty request must be fully sent in one actual sendmsg call. The rights
profiles duplicate one owned read-only /dev/null handle in the ancillary array;
they do not supply a PF capability. The client closes its owned source handle,
receives no bytes/control/truncation, records EOF or the pressure-only explicit
reset, closes its socket and
requires its original three descriptors. Receive errors cannot pass as EOF; ECONNRESET qualifies only profile 7 and is
reported separately, with contradictory or unresolved closures rejected.
Client connect/send/read share a six-second monotonic deadline. The stall profile
must remain live for at least 2.5 seconds; this is a coarse rejection of immediate
closure, not a measured three-second deadline or performance claim. Entry hard
NOFILE 128 cannot admit 125 received rights alongside its four fixed descriptors.
Actual complete send is still mandatory. A separate root-only socketpair preflight
requires 128-right send to fail with E2BIG, then a 125-right send/receive round trip
with all rights counted and closed, restoring exactly three descriptors. This
checks the actual pinned-kernel boundary before long builds rather than treating
a sender refusal as descriptor delivery. The [kernel implementation](https://github.com/openbsd/src/blob/master/sys/kern/uipc_usrreq.c)
expands private fdpass records into a bounded cluster and rolls back recipient
allocation failure; these mechanisms motivate the cases, while native outcomes
establish this candidate's actual limits. No claim of all 125 rights installed
inside the constrained product entry or independent syscall tracing is made.

Before each case, fresh numbered native PF reads bracket actual collection.
The controller drains the owned healthy listener, selects the final cache after
idle and checks those retained facts against the temporally ordered bracket.
It corroborates the owned Core's IDs, stopped state and direct-child absence,
then starts the fixed listener while Core is stopped. No HTTP runs during pause.
The idle listener's fixed native descriptor table/child observations, empty safe
journal, socket authority and reserved worker absence must pass before input.

After client explicit no-fact closure/reap, require the owned listener to exit 70 and be reaped,
reserved real/effective worker identity absence and independent native process
name inventory with no remaining fixed entry/worker, continued stopped/childless Core,
unchanged socket identity and the same journal inode now safely holding `!`.
Resume the same Core, trigger a refresh and require honest stale/native-error,
ready OS and exact retained native rows/scope/scanned/count/fact times. Compare
selected API, actual CLI, full and qualified fragment Console and every limit-one
page for both previous and failed selections. Empty transport has no richer
status envelope: do not invent typed timeout or malformed public codes.

Remove only the owned safe socket and require restart refusal even without that
socket. After corroborated idle Core pause and resolved owned processes, explicit
root fixture reconciliation exclusively locks and renames the intact original
journal to a fixed admission-fault-1 through admission-fault-8 archive. It creates
a distinct empty journal with O_EXCL; it never truncates the failed inode. Existing
safe-type/authority/single-link/inode checks remain mandatory. Verify unchanged
entry and actual worker image hashes. Explicitly start the new owned listener,
resume the same Core, and require fresh independent native counter brackets and
all public consumers/pages, with immutable failed selections and intact archives.
All eight failed markers and both original images must remain unchanged at matrix
completion, before the existing intentional failing-entry gate; the driver requires all eight `!` hashes independently after public checks.

Host regressions reject omitted/contradictory/duplicate/private probe fields,
wrong mode/authority/status/byte/right counts, replacement/cleared/omitted archives
and partial or old qualification receipts. The existing bounded rule fuzz target
also exercises the new probe decoder. Native qualification requires every
independent Test/Fuzz seed group, nineteen ordinary, twenty-nine public rule and
ten standalone worker checks, eight exact mode/send byte/right/closure rows, all earlier six peer cohort results, five worker
archives, source closure, root/argument refusals, native fixture/header hashes,
unchanged PF/configuration/routes/services snapshots, VM teardown and base image.
Root and native rights round-trip preflights plus six fixed-argument/authority refusals run before product builds.
Core fixture preparation is reused; Core test assertions are not borrowed.

This adds no product mutation, runtime dependency, public selector, installed
service or recovery command. This finite serial matrix does not qualify a
continuously collecting Core during adversarial requests, listener fairness/floods,
all ancillary forms, continuous/exhaustive descriptor or descendant containment,
active normal worker/PF ioctl interruption, fault forwarding, sustained resource
budgets, functional health, browser/hardware/install or full M1. Process absence
is a bounded native observation; entry-before-PF ordering remains the reviewed
implementation contract, not independently traced syscall absence here.
