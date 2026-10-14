# Native transport descriptor-send evidence correction

Date: 2026-10-14, America/Denver. Status: scoped native component pass.
[Machine receipt](transport-rights-evidence-2026-10-14.json),
[Core PR #79](https://github.com/gonz0w/arxwall-core/pull/79),
[Test Design](../../milestones/M1/pf-transport-TDD.md),
[ADR 0018](../../adr/0018-connected-pf-rule-transport.md).
Advances Core #43; broad failure/resource and full M1 acceptance remain open.

Executed clean signed Core candidate: `3919ceb7ea0044b6657df78ce450c515257ad374`.
All 105 selected inputs matched that Git revision and current
bytes before/after qualification. The later signed evidence-only commit changes
no selected inputs and does not upgrade the native candidate. Historical
receipts retain their recorded candidates and scope.

## Corrected behavior and results

The older transport request fixture ignored WriteMsgUnix errors and used 128
rights as a purported receiver refusal. That result cannot establish delivery of
128 rights. The independent [Conformance admission matrix](https://github.com/gonz0w/arxwall-conformance/pull/89)
identified and qualified the actual sender boundary separately; its earlier
candidate-specific public receipt is not rerun or upgraded here.

The test-only send helper now refuses evidence on every syscall error or partial
payload/control send, including contradictory full counts with an error. Portable
regressions preserve those errors, reject empty/negative/oversized counts and
accept only complete actual transfers. This helper is absent from product builds.

Actual permitted requests require complete native payload/control sends and
write EOF, except the deliberate stall. Wrong-peer/type clients still attempt a
valid request and allow only known early-close errors, so an empty fallback
cannot hide a missing credential check. The admission-only C image has no
PF/startup linkage. Exact/fragmented admission and all existing request/authority/
FD/deadline refusals passed. Actually sent one and 124 rights exercised ancillary
refusal; 125 actual rights exceeded available slots under the fixed entry limit.
All refused requests emitted no facts. This does not independently trace how
many rights the constrained entry installed or prove continuous kernel references.

The 128-right send explicitly returned native E2BIG with no accepted payload or
control. An exact request on that same connected stream then admitted successfully,
proving that kernel rejection did not deliver rights or pollute the request.
That is a sender-limit check, separate from recipient admission refusal.

For response-side one/64 rights, every server request/read and complete actual
send was checked. Each cohort contained exactly 17 transfers. Missing/partial/
failed transfers cannot pass even if the client also refuses. The warmed client's
descriptor count remained unchanged through every repeated boundary. Existing
strict client no-fact/frame/EOF/cancellation/authority/error outcomes passed.
Large fragmented 512-row and maximum uint64 responses remained exact.

All 9 mandatory prior/current native probe groups passed. Exact
named tests, including the new send regression, and all seven transport assertion
lines were required by the driver. Prior binding/helper/read-only/rule/C-worker/
jailed-Go/startup/supervision gates passed, including real native rule counter
comparisons and owned worker cleanup. The scoped connected transport run remains
separate from long-lived listener/public/API/CLI/Console composition.

Host foundation, 75 Python tests, Go/pure-Go/vet/cross-build, whole-suite race and
nine bounded fuzz targets passed. Native execution uses the mandatory regression
and existing test groups; native mutation fuzzing is not claimed. Signature and
DCO verification passed. Base C/static Go/CGo executable, native header/tool,
source and archive hashes are in the sanitized receipt; no private inventories,
counters, PIDs, keys or failure streams are published.

Native configuration/PF/forwarding/service/routes snapshots stayed unchanged
after fixture preparation, source closure passed, bootstrap credentials were
rotated/refused, the owned VM was torn down and the base image stayed unchanged.
The isolated OpenBSD 7.9 AMD64 guest ran under QEMU TCG on ARM64; this is functional
component qualification. No live gateway, NAS, compute or installed service was
changed.

## Limits

This repairs evidence in existing test-only fixtures and qualification gates.
It introduces no runtime policy, dependency, selector, privileged operation or
recovery behavior. Root/filesystem and fixture identities remain trusted. Complete
sends establish delivery to the kernel, not independent syscall tracing of every
receiver capability lifetime. Continuous stress/flood/fairness, arbitrary escaped
descendants, active normal worker/PF ioctl interruption, actual fault-forwarding
continuity, sustained resources/hardware, installed-service and full M1 acceptance
remain open. Public Conformance matrices and historical receipts keep their own
executed candidates and scope.
