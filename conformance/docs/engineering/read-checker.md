# Independent read checker

Status: Implemented candidate; native evidence is recorded separately. The
canonical milestone remains Core's M1 packet. Read its requirements before
interpreting this check as acceptance.

Use Core at the product root and Console in `console/` with their pinned
toolchains (`make build` from each component directory), then run in `conformance/`:

```sh
make check lint test secrets go-check go-race go-fuzz
make local-composition
```

The local composition is portable feedback. It launches the explicitly selected
Core, CLI and Console binaries with disposable private state, separate generated
credentials and IPv4 loopback listeners. It never connects to an existing daemon.
Run as an unprivileged user. The checker requires `--disposable` and absolute,
regular executable paths; its native mode additionally requires OpenBSD AMD64.
Success prints only fixed check identifiers. Current Core/Console candidates
must implement history v1 and its traffic view. Portable history absence is
explicit; native lo0 history and all embedded synthetic Console examples have
mandatory separate checks. Failure prints a bounded stage name.

For native qualification, commit the complete product candidate and run:

```sh
make native-read
```

This manual target reuses Core's pinned disposable OpenBSD 7.9 AMD64 VM fixture,
not its product assertions. It compiles Core and CLI with native CGo, transfers
checksum-verified pure-Go Console/checker binaries, checks root refusal, and runs
the independent checker and its decoder/HTML component tests as nobody.
A separate disposable root controller starts the reviewed helper fixture, launches
Core/CLI/Console and request probes as UID/GID 32767, and checks independent PF
facts, helper denials, missing/stale recovery and restart expiry. This controller
is also required to refuse unprivileged invocation. See the
[PF test design](../testing/M1-pf-composition.md) and its
[native receipt](../research/M1/pf-conformance-2026-10-10.md).
Exact three-repository revisions and selected
source hashes are captured before building and checked again afterward.
The existing VM harness rotates and rejects the bootstrap SSH key before the
read-only baseline, compares native observation snapshots, removes the VM and
checks its base image.

Private reports remain in ignored `.tools/`. Publish only a reviewed receipt of
candidate hashes, toolchain/profile, mandatory results and cleanup comparisons.
Never publish private paths, credentials, inventories or raw native diagnostics.
The fixture needs the locally provisioned Core VM/toolchain resources described
in Core's native startup guide; it is intentionally separate from CI and the live
fiber gateway. No service is installed and no appliance cutover is performed.

Read the [test design](../testing/M1-read-composition.md) for the exact scope.
The [history qualification receipt](../research/M1/history-conformance-2026-10-09.md)
records the fourteen-check native composition and independent component suite.

For labelled rules, commit the paired Core/Console/Conformance candidates and run
`make native-rules`. The separate fixed-path root controller runs products as
UID/GID 65534, compares all rule totals against independent numbered pfctl reads,
walks every page and exercises listener outage, explicit fixture restart, failed
dispatch interlock and Core restart expiry. It requires the mandatory ordinary
group, all independent component passes and nine rule checks together. Read the
[rule test design](../testing/M1-rule-composition.md) for bounds and exclusions.
The seven aggregate PF helper checks remain scoped to `make native-read`.
The [rule native receipt](../research/M1/rule-conformance-2026-10-10.md) records
the complete scoped pass and excludes earlier failed harness candidates.

## Named local service-check consumer profile

Build the Core/CLI and nested Console candidates, then run `make named-consumers`.
It requires disposable local binaries and runs unprivileged with its own temporary
credentials/state. `make native-named-checks` freezes the three source candidates,
cross-builds pure-Go binaries and executes them and every independent component
Test/Fuzz seed in the owned OpenBSD VM. See the
[grouped Test Design](../testing/M1-named-service-consumers.md).
This distinct profile adds no native ntpd socket access and does not upgrade
existing read/PF/rule/history/forwarding/resource receipts or browser acceptance.

## Actual native ntpd consumer composition

Commit the complete product candidate and run `make native-ntpd-consumers`. The
owned disposable VM builds native CGo Core/CLI, the fixed static production ntpd
reader and independent C observers; pure-Go Console/checker/component binaries
are cross-built and executed there. A separate root fixture supervisor launches
Core/CLI/Console at 65534 with no groups. The reader drops itself to 32764; an
independent kernel observer verifies its steady profile and owned PID. The
controller refuses unprivileged invocation and accepts no native target/helper
selector. This is foreground fixture execution, not installed account/service
separation or a live-appliance command.

The [grouped Test Design](../testing/M1-ntpd-consumer-composition.md) covers real
daemon/public consumer parity, timeout/kill/stale facts, retained endpoint
interlocks, explicit reconciliation/recovery, Core empty-cache/restart expiry
and cleanup together. The [native receipt](../research/M1/ntpd-consumer-composition-2026-10-15.md)
records the exact passing candidate, preparation input-ordering repair and
unqualified first attempt. Source/native inputs, read-only preservation and owned
VM/base integrity are mandatory. Browser engines, sustained resources, current
forwarding, installed services, other service predicates and full M1 remain open.

The current command also compiles a first-party fixed-endpoint native C requester
and requires the five [admission/finite-pressure groups](../testing/M1-ntpd-admission-pressure.md):
actual caller identities, malformed/slow frames, actually sent ancillary rights,
retained endpoint recovery and a joined mixed management cohort. It preserves
all nine lifecycle groups, requiring fourteen exact ordered groups together.
The [admission receipt](../research/M1/ntpd-admission-conformance-2026-10-15.md)
records the exact current qualified candidate; historical receipts retain their
original scope. Fixture rights delivery does not prove receiver acceptance;
finite cohorts do not qualify sustained resources or fairness.

For independent traffic during the ntpd lifecycle, use the distinct
`make native-forwarding-ntpd` profile with the complete clean committed product.
Its [Test Design](../testing/M1-ntpd-forwarding-recovery.md) retains the full
fourteen-group composition and all peer negative controls/preservation gates.
The controller's fixed `--forwarding` fixture mode accepts only ordered stdio
kill/restart/stop checkpoints; it does not add product service control or native
target selection. Original standalone execution keeps its automatic sequencing.

The [native ntpd forwarding receipt](../research/M1/ntpd-forwarding-conformance-2026-10-16.md)
records the scoped passing candidate, preserved source/image closure, all native
component/consumer/traffic gates and the interrupted unqualified bring-up. It
does not qualify installed startup, browser engines or appliance performance.
