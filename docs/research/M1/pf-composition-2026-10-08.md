# Native aggregate PF/cache/API/CLI composition

Date: 2026-10-08. Scope: explicit development PF observations on disposable
OpenBSD 7.9 AMD64. M1 remains in progress.

Candidate: `34e090715c347208ef21fb5b2cc08f92d3c250eb`, clean signed/DCO source. The
[sanitized receipt](pf-composition-2026-10-08.json) records selected source,
native executable, kernel/header and pinned toolchain hashes with required
outcomes. Related: [ADR 0010](../../adr/0010-pf-cache-management.md),
[Test Design](../../milestones/M1/pf-composition-TDD.md),
[development command guide](../../engineering/development-startup.md).

## Results

All four mandatory probe groups passed: native PF client boundaries, the private
protocol/transport suite as nobody, public management tests as nobody, and actual
compiled helper/Core/CLI composition. The management suite's identity-specific
root cases skip as nobody; this increment does not rerun the earlier separate
root management/startup qualification. The native client boundary independently
rejects construction as root and runs its six child cases as UID/GID 32767.

The native client cases use real Unix seqpacket sockets with root-owned private
parents and socket modes. They cover successful disabled PF and maximum uint64
state counts, oversized responses, socket symlinks, writable parents and an
offline helper. A separate case sends 64 descriptor rights per response;
after warming the Go poller, sixteen repeated refusals acquire no facts and
leave the measured descriptor count unchanged. Protocol tests refuse malformed,
duplicate/unknown fields, alternate versions/types, missing/error facts and
oversized JSON; fixed requests, peer denial and cancellation also passed.

The independent composition executable imports only the Go standard library,
with its own bounded public JSON reader and pfctl output parser. Its root fixture
controller starts the existing controlled helper launcher, then compiled native
CGo Core and CLI as UID/GID 32767. The helper permanently drops to UID/GID 32766.
Root fixture connections receive unauthorized responses; the permitted Core
client reaches the fixed PF operation after verifying native peer identity.

Aggregate enabled/state-count facts matched stable independent `pfctl -s info`
readings before and after collection. The probe permits up to five generation
retries if state counts churn. API summary, selected-generation PF endpoint and
compiled CLI agreed, including timestamps and status. Twenty cached selected
generation reads remained consistent; the capability flag reported configured PF.

Stopping only the owned helper left Core running. The next generation retained
previous PF facts and successful-fact timestamp, with explicit stale/native-error
status and a new attempt. OS observations remained ready, and the earlier selected
generation retained its section. Restarting the owned helper recovered ready PF
observations without restarting Core, again matching the independent oracle and
CLI. Core's normal signal shutdown released its listener and the fixture reaped
its helper. The public receipt contains only fixed assertions and test names,
never tokens, raw inventory, PF counts or native diagnostics.

The initial qualification attempt passed the native boundary, management and
composition groups but failed to launch the protocol group because its nested
shell selector was unquoted. That attempt was not qualified. The launcher fix
has a shell-syntax/selector regression, and the complete clean candidate rerun
passed every mandatory group.

Local foundation/lint/secret checks, 41 Python regressions, normal/pure-Go suites,
host race checks, four bounded fuzz targets and OpenBSD cross-builds passed.
Existing independent portable Core/Console composition passed all eight checks
with PF disabled; its coverage remains separate from this native PF proof.

## Isolation and limits

QEMU 11.1.1 TCG emulated four AMD64 CPUs with 4096 MiB RAM on an ARM64 host. Guest
external egress and host mounts were disabled. The public bootstrap SSH key was
replaced and verified unusable before baseline. No persistent product service
was installed. Configuration files, main PF rules, forwarding flags, enabled
services and route topology remained unchanged; route activity counters may
differ. The guest was destroyed and the original image verified unchanged.

This qualifies the scoped development PF/helper/cache/API/CLI flow. The helper
entry point remains the existing test launcher rather than packaged appliance
startup. Full service startup sanitation/confinement, complete helper attack
suite requalification, PF labels/rule counters, counter history, Console/browser
PF views, independent forwarding traffic continuity, resource/performance budgets
and full M1 acceptance remain open. The pinned patch list records fixture input,
not current-errata release support.
