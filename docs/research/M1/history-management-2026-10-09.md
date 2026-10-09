# Native history API and CLI qualification

Date: 2026-10-09. Scope: explicit development Core/cache/history/API/CLI
composition on disposable OpenBSD 7.9 AMD64. M1 acceptance remains open.

Qualified candidate: `01e7bc1b12a15eba605d065c6c5f292481854737`, clean SSH-signed
and DCO-signed-off revision. The [sanitized receipt](history-management-2026-10-09.json)
records the complete source closure, binary/toolchain, required test groups and
isolation/teardown comparisons. This evidence follow-up changes no qualified
product or native-runner source. Related: [ADR 0012](../../adr/0012-history-management.md),
[contract](../../contracts/history-v1.md) and
[Test Design](../../milestones/M1/history-management-TDD.md).

## Results

All four mandatory native probe groups passed: root startup refusal, unprivileged
command tests, unprivileged management tests and independent native composition.
They require 26 top-level tests, two fuzz seed runners and eight fixed composition
assertions. Tests ran on the actual guest kernel. Core, CLI and the probe were
built with pinned Go 1.27.1 and CGo using OpenBSD's compiler. Core SHA-256:
`4665064a6ae1108fcf073ab87fddfb7f0902c0989cdcc8d62b06845c08dbcdf1`.

The standard-library-only probe imports no Core packages or wire DTOs. It reads
raw counter and interface pages at two exact generations, then compares the
history points' totals, identity and independent counter intervals. It derives
unsigned differences and positive completion separation independently, and
checks exact delta strings/nanoseconds. These raw public pages are the history
comparison oracle; this run does not independently meter packets at the kernel.
Repeated pinned reads preserve the same samples after a newer publication.
Compiled CLI history agrees with HTTP. Signal shutdown releases the listener;
restart changes context and returns 410 for old history IDs.

Synthetic API/CLI tests cover maximum uint64 values, zero, null baseline/gaps,
failure with retained inventory, reset/identity/timing reasons, query bounds,
auth/browser denial, private-error redaction and original JSON preservation.
The published vectors are synthetic; no native interface/reset mutation was
induced. All management and command requirements must pass rather than skip,
apart from the explicitly separate root-only cases.

Host repository/lint/secrets checks and all 48 Python regressions passed, alongside
normal/pure-Go tests, host race tests and OpenBSD cross-builds. Bounded fuzz gates
passed for history selectors (15,554 executions), traffic arithmetic (638,509),
PF request/response, native parsers and management selectors. Host race/fuzz
results are macOS ARM64 evidence, not native race instrumentation.

The portable startup probe confirms history absence on an unavailable native
profile and restart expiry. All eight existing independent portable composition
checks passed against the recorded Core/Console/Conformance revisions. They
qualify compatibility with existing consumers, not Console history charts.

## Isolation and evidence handling

The pinned OpenBSD image ran under QEMU 11.1.1 TCG on ARM64 with four virtual
CPUs, 4096 MiB RAM, isolated user networking, no host mounts and no guest egress.
The bootstrap SSH key was rotated and rejected before baseline. Configuration,
PF rules, forwarding settings, enabled services and route topology passed the
before/after comparison. Route activity may change with fixture SSH traffic.
The VM was destroyed, the base image verified unchanged, and qualified sources
checked again. No persistent product service or live appliance was touched.

Receipts omit raw native inventories, output/error streams, credentials and
private diagnostics. Secret scanning falsely matched two public credential
source-file SHA-256 lines. Exceptions bind to this exact receipt path, source
name and digest; regressions still detect an actual API key or the same line
elsewhere. No general secret-scanning exclusion was added.

## Remaining qualification

Console traffic charts, independent history consumer conformance, PF rule
counters, base-service health, complete startup/confinement and full forwarding
acceptance remain open. Identity clues and wall-clock timestamps cannot prove
unobserved lifetime changes or physically exact throughput. No combined RSS,
CPU/latency or hardware performance result is claimed. The recorded patch list
is an input, not proof of current errata/release qualification.
