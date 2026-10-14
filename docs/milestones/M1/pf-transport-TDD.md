# M1 connected PF rule transport Test Design

Status: Proposed component gate. Date: 2026-10-10.
Design: [ADR 0018](../../adr/0018-connected-pf-rule-transport.md).

| Requirement | Test and acceptance evidence |
| --- | --- |
| CT-01 fixed peer and FD admission before PF | `TestNativeRuleTransport`: admission-only C entry with no PF/startup linkage, exact and byte-fragmented requests succeed; wrong UID, missing FD, regular FD and listener fail |
| CT-02 exact request, bounded time and no supplied capabilities | Same native test: empty/version/operation/duplicate/trailing/oversized requests, actually sent 1/124/125 rights and missing write EOF refuse; stall exits 72; every refusal emits no facts |
| CT-03 actual confined read through authenticated client | Same native test: root-bound stream, UID/GID 65534 `ReadConnected`, fixed C/Go worker, three actual labelled rows, nonzero traffic and independent PF bounds; UID 32765 has no surviving processes |
| CT-04 complete bounded response with exact counters | `TestConnectedStreamBoundsAndEOF` and `TestNativeConnectedClientBoundary`: fragmented canonical empty and >128 KiB/512-row frames with maximum uint64 values agree exactly; empty/trailing/malformed/overflow and missing EOF acquire no facts |
| CT-05 cancellation and early authority refusal | `TestConnectedCancellationDuringReply` and portable component test: canceled partial reply/pre-canceled context and wrong identity send no bytes; unsupported public profile closes without bytes; native root client refuses; actually non-root-bound server receives no request |
| CT-06 native response rights cannot leak | Native client child warms poller, repeats each boundary 16 times, verifies descriptor count unchanged; root server fully sends 17 one-right and 17 64-right replies and client rejects without facts using header-only control space |
| CT-09 sender evidence cannot substitute receiver refusal | `TestTransportFixtureCannotQualifyReceiverFromFailedOrPartialSend` rejects failed/partial payload/control sends; native 128-right send returns E2BIG with no accepted bytes/control, then exact request on the same stream succeeds; every admission/reply rights case checks actual sends |
| CT-07 no regression in worker isolation | `make native-rule-transport` requires all eight preceding native groups including startup/refusal, supervisor deadline/output/exit/frame, cleanup and controlled restart |
| CT-08 reproducible scoped evidence | Clean signed candidate; complete input hashes, native binary/header hashes, unchanged selected source and base image, VM teardown; sanitized receipt/prose; source transfer and every qualification outcome regression-tested |

The driver compiles production fixed paths but executes only separately compiled
literal disposable startup paths. Child/server mode/path flags belong to the
native test binary, never the product entry. Socket permissions in the fixture
intentionally permit wrong callers to reach credential verification; they do
not select a production listener namespace. The root controller supplies the
accepted FD and owns/reaps every launched fixture. Private counters and process
output remain in ignored receipts; public evidence contains outcomes and hashes.

Host/race/parser fuzz checks establish portable framing/lifecycle behavior only.
Native CGo credential, ancillary-descriptor, PF and sandbox claims require all
named native passes and fixed assertions, not merely a zero exit. Missing input,
a skipped test, absent prior group or changed selected source fails qualification.
The response cannot report readiness before EOF even if its bytes already form
valid JSON. A transport refusal cannot substitute zero counters.

This gate does not qualify a long-lived listener, queue/admission concurrency,
serialized service dispatch, account provisioning, fatal watchdog recovery,
public rule cache/history/API/CLI/Console, independent forwarding or full M1
acceptance. The complete product remains unsuitable for live gateway cutover.

## Native send evidence correction

The historical 128-right fixture ignored WriteMsgUnix errors. Its old denial
result cannot establish 128-right delivery. This candidate separates the kernel
sender limit from recipient admission: one and 124 actually sent rights exercise
ancillary refusal; 125 actual rights exceed the admission entry's 128-file limit
with its four fixed descriptors. The 128-right send must return E2BIG with no
accepted bytes/control, followed by successful exact admission on the same stream.
No PF/startup implementation is linked into that admission-only fixture.

Every permitted raw request requires complete payload/control sends and write
EOF, except the deliberate stall. Wrong-identity/type clients attempt an otherwise-valid request; only known
early-close errors are permitted, so empty input cannot mask a missing authority
check. Every native one/64-right reply requires a complete actual send; both
cohorts must contain exactly 17 transfers and retain the client's warmed descriptor
count. Failed sends/request reads or incomplete cohorts fail the test even if the
client also refused. The new send regressions and three exact assertion lines are
mandatory in the native driver. Historical receipts retain their candidates and
scope; the stronger claims require a fresh native receipt.
