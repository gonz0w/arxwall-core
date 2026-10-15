# M1 native observation and console

Status: Proposed implementation packet. Date: 2026-10-08.
Owner: Cam. The maintainer authorized specification and development setup in chat;
this packet is submitted for review and does not assert native qualification.

Read [PRD](PRD.md), [EDD](EDD.md), and [Test Design](TDD.md).

The [dashboard roadmap](../dashboard-roadmap.md) and
[design/acceptance targets](../../ui/dashboard-design.md) plan subsequent uPlot
enhancement of the existing public per-interface history. Current Console SVG
and manual reload remain unchanged. A scoped approved PRD/EDD/Test Design and
applicable ADR must precede assets or implementation. The
[traffic dashboard packet](traffic-dashboard/README.md) proposes those concrete
slice A decisions for review. Scoped public rule/Console/independent composition
is now recorded below; private components alone do not establish that evidence.

The public history transport increment follows
[ADR 0012](../../adr/0012-history-management.md),
[history contract](../../contracts/history-v1.md) and
[Test Design](history-management-TDD.md). It adds authenticated cached history
reads and original-JSON CLI output. Console charts remain subsequent work.

[Native history transport evidence](../../research/M1/history-management-2026-10-09.md)
records actual CGo counter/history/API/CLI agreement, pinned sample stability and
restart expiry alongside required component and isolation gates. It does not
complete forwarding, Console charts or full M1 acceptance.

## Implementation order

1. Spike native output/version behavior, helper peer credentials and Go sandbox
   compatibility on a disposable OpenBSD 7.9 AMD64 VM. Resolve exact read commands
   and privilege needs before coding native collectors.
2. Add sanitized disposable output fixtures and bounded parser/error tests.
3. Implement fixed native read operations, deadlines and output limits.
4. Add generation-based collection/cache and the management read contract.
5. Add loopback authentication/session protection and CLI contract consumers.
6. Build full-page Go Console views, then HTMX refresh and counter charts.
7. Run independent Conformance, no-change, failure, native and manual UI gates.

Each step gets a coherent PR and evidence. Core and Console may use synthetic
fixtures for development but must visibly label them. No mocks support native
compatibility claims. No PF reload, interface/route/service write, package install,
key export or host adoption operation belongs in M1.

The bounded counter-history cache increment follows
[ADR 0011](../../adr/0011-counter-history-cache.md) and
[history Test Design](history-TDD.md). It retains exact totals and conservative
delta/gap semantics internally. That cache-only checkpoint left public history
transport, CLI consumption and charts for later; its management capability
remained false. ADR 0012 above adds the public transport.

[Counter history evidence](../../research/M1/counter-history-2026-10-09.md)
records all required synthetic cache tests and fuzz seeds passing as nobody on
native OpenBSD, unchanged source/isolation comparisons, and VM teardown. It does
not qualify actual collector/history composition or a public history consumer.

The Core aggregate PF increment explicitly attaches the helper to the shared
cache and public API/CLI under [ADR 0010](../../adr/0010-pf-cache-management.md) and
[PF composition Test Design](pf-composition-TDD.md). Console PF views, rule
counters and full independent forwarding acceptance remain subsequent work.

[ADR 0013](../../adr/0013-pf-labelled-rule-reader.md) and the
[rule reader Test Design](pf-rules-TDD.md) isolate the next native capability:
bounded labelled main-ruleset counters, with explicit read scope and ticket
cleanup. This component does not extend the aggregate helper protocol or public
API. OpenBSD's `pf` pledge excludes these reads, so production transport requires
a separately reviewed worker/broker with a bounded pre-pledge collection phase.
Nested anchors, counter history and complete M1 acceptance remain open.

[Native rule reader evidence](../../research/M1/pf-rules-2026-10-10.md) records
four passing groups at the signed candidate, including independent counters,
repeated ticket reads and the native pledge incompatibility. The earlier failed
pledged-read candidate is explicitly excluded from qualification.

[PF composition evidence](../../research/M1/pf-composition-2026-10-08.md) records
the passing native client, protocol, public management and independent
helper/cache/API/CLI probe groups. The same Core process recovers after the owned
helper is stopped and restarted. This remains explicit development composition.

[ADR 0014](../../adr/0014-pf-rule-worker-boundary.md) and the
[worker architecture Test Design](pf-worker-TDD.md) isolate fixed exec, an
exec-persistent jail, capability handoff and whole-process deadline/output limits.
The disposable experiment uses static base-C primitives only; Go/CGo startup,
production broker/transport and public integration remain separate increments.
[Native worker evidence](../../research/M1/pf-worker-2026-10-10.md) records all
five probe groups passing and the explicit limits of the C experiment.

[ADR 0015](../../adr/0015-jailed-go-pf-rule-worker.md) and the
[Go worker Test Design](pf-go-worker-TDD.md) implement a one-shot collector and
canonical private frame, with static native Go/CGo jail startup and same-group
process/resource cleanup qualification. Production supervision/admission and
public integration remain separate increments.
[Native Go worker evidence](../../research/M1/pf-go-worker-2026-10-10.md) records
six passing groups, exact counters and the explicit production/adversarial limits.

[ADR 0016](../../adr/0016-rule-worker-startup-validation.md) and the
[startup validation Test Design](pf-worker-startup-TDD.md) implement fixed jail,
static executable and exclusive-owner checks before runtime startup. Production
supervision/recovery, caller transport and public integration remain separate work.
[Native startup evidence](../../research/M1/pf-worker-startup-2026-10-10.md) records
all seven probe groups, static actual Go execution and scoped no-change checks.

## Decisions to resolve in the native spike

OpenBSD command output variability, counter widths/reset behavior, privileges
for PF summaries, the narrowest peer credential mechanism, descriptor handling,
pledge/unveil behavior under the Go runtime and process resource limits. Any
required syscall library needs a reviewed dependency decision. These are scoped
implementation questions; they do not block preparing the development foundation.

## Initial research checkpoint

The [2026-10-08 native research](../../research/M1/native-observation-2026-10-08.md)
records actual disposable OpenBSD reads, privilege and libc boundary results,
Go startup pledge profiles, synthetic fixtures and limited no-change comparisons.
At that checkpoint the in-process binding, full helper policy and M1 acceptance
remained open.

The following candidate implements a narrow base-libc binding under
[ADR 0004](../../adr/0004-openbsd-libc-security-binding.md) and the
[binding Test Design](native-bindings-TDD.md). Native component qualification
must precede selection of the complete helper policy.

[Native binding evidence](../../research/M1/native-bindings-2026-10-08.md)
records the passing component candidate. The complete helper policy and full M1
acceptance remain open; no product startup or management API is implemented yet.

The [PF-only helper checkpoint](../../research/M1/pf-helper-2026-10-08.md)
adds a caller-verified aggregate status operation, permanent privilege drop,
bounded seqpacket admission and native evidence under
[ADR 0005](../../adr/0005-pf-read-helper.md). Labels/counters, ordinary collectors,
public management contracts and complete M1 acceptance remain open.

The [inventory checkpoint](../../research/M1/inventory-2026-10-08.md) qualifies
unprivileged OS/interface/address/counter and table-zero IPv4/IPv6 reads under
[ADR 0006](../../adr/0006-unprivileged-inventory.md) and the
[inventory Test Design](inventory-TDD.md). The shared generation cache, public
management contract and authenticated consumers remain separate work.

The shared inventory cache candidate follows
[ADR 0007](../../adr/0007-observation-cache.md) and the
[cache Test Design](cache-TDD.md): serialized collection, bounded immutable
generations, and distinct latest-attempt/fact freshness. Public contracts,
authentication, PF composition, counter history and full M1 acceptance remain open.

[Cache evidence](../../research/M1/cache-2026-10-08.md) records the passing
synthetic lifecycle suite on native OpenBSD. It does not establish native
collector/cache composition or complete M1 acceptance.

The management candidate follows [ADR 0008](../../adr/0008-management-boundary.md),
the [public contract](../../contracts/management-v1.md), and
[Test Design](management-TDD.md): backend bearer authority, exact loopback
transport and generation-bound read pages. Console browser security, startup,
native PF composition and independent consumers remain separate work.

[Management evidence](../../research/M1/management-2026-10-08.md) records the
required native root-refusal and unprivileged suites, including both real
loopback families. The source uses synthetic observations and an empty real
cache; complete native composition and full M1 acceptance remain open.

The explicit development startup/CLI candidate follows
[ADR 0009](../../adr/0009-development-startup-cli.md) and
[Test Design](startup-TDD.md). It composes the existing inventory/cache/API in
an unprivileged foreground process and provides one-response JSON CLI reads.
See the [development command guide](../../engineering/development-startup.md).
Service packaging/confinement, PF integration, browser Console and independent
Conformance remain separate work.

[Startup evidence](../../research/M1/startup-2026-10-08.md) records passing CGo
inventory/cache/API/CLI flow as nobody on disposable OpenBSD, independent HTTP
authentication and interface-name checks, actual signal shutdown/restart expiry
and limited unchanged-config comparisons. Full appliance startup/confinement and
complete M1 acceptance remain open.

The [fixed foreground rule supervisor](../../adr/0017-fixed-rule-worker-supervision.md)
and [Test Design](pf-supervision-TDD.md) scope the next bounded native component.
`make native-rule-supervision` includes all prior worker/startup gates and seven
compile-time failure images. Installed services and public rule transport remain
separate work.
The [native supervision evidence](../../research/M1/pf-supervision-2026-10-10.md)
records the fixed foreground component's qualified source and remaining scope.

[ADR 0018](../../adr/0018-connected-pf-rule-transport.md) and the
[connected transport Test Design](pf-transport-TDD.md) scope caller/request
verification before PF and complete bounded replies. This connected component
requires a trusted external dispatcher; listener lifecycle, queue bounds,
serialization, recovery and public rule views remain open.

[Native connected transport evidence](../../research/M1/pf-transport-2026-10-10.md)
records nine passing groups at the final signed candidate, actual counters,
ancillary/credential refusals and source/base/teardown checks. It does not
qualify a production listener, recovery loop or public rule consumer.

[ADR 0019](../../adr/0019-fixed-rule-listener-dispatch.md) and the
[listener Test Design](pf-listener-TDD.md) add an explicitly started fixed
foreground listener with serialized child dispatch and an operator-reconciled
persistent interlock. Service installation, account provisioning, automatic
recovery and public rule integration remain subsequent work.

[Native listener evidence](../../research/M1/pf-listener-2026-10-10.md) records all
ten native groups passing, overlapping actual reads, namespace/peer refusals,
graceful stop and retained interlocks after timeout or parent death. Exact inputs,
rejected candidates, unchanged comparisons and teardown are recorded separately
from unqualified installed-service, automated-recovery and power-loss behavior.

The [cached public rule observations design](../../adr/0020-pf-rule-observations.md),
[contract](../../contracts/pf-rules-v1.md) and
[Test Design](../../milestones/M1/pf-rule-observations-TDD.md) connect the fixed
foreground listener to Core's shared cache and authenticated API/CLI. Explicit
`--pf-rules` selects the fixed reader; scope, exact counter strings and missing/
stale facts remain visible. `make native-rule-observations` requires actual
listener/cache/API/CLI agreement plus all prior listener gates. Console views,
installed services and full M1 acceptance remain subsequent work.

[Native public rule evidence](../../research/M1/pf-rule-observations-2026-10-10.md)
records fifteen passing groups at the corrected signed candidate, exact source
inputs, the rejected equal-counter oracle attempt, retained failure interlocks
and unchanged base/teardown checks.

## Current integrated read checkpoint

[Console labelled-rule views](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-rules-2026-10-10.md)
and [independent rule composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md)
now cover exact API/CLI/HTML counters, pinned paging, missing/stale facts, owned
listener outage/restart/interlock and Core restart expiry at their named candidates.
The independent receipt records 26 component tests, 16 ordinary composition
checks and nine rule checks. It explicitly excludes three failed earlier
candidates and does not requalify the older aggregate-helper seven-group suite.

Current read views include inventory, aggregate PF, labelled main-ruleset rule
snapshots, counter history/SVG and manual HTMX reload. Older checkpoint paragraphs
above describe their historical scope, not present capability absence. Base-service
health, complete native failure/stress/resource coverage, independent dual-stack
forwarding, full browser/accessibility and overall M1 acceptance remain open.
Installed-service/appliance/release qualification is separate. No live appliance
cutover follows from the completed read increments.


The optional Core [ntpd synchronization check](service-health/README.md) adds
one named local daemon predicate through the shared cache/API/CLI. Its
[component evidence](../../research/M1/ntpd-status-component-2026-10-15.md)
records 14 native composition groups, initialization/transport/confinement,
explicit failure recovery and all earlier unqualified attempts at exact inputs.
This is a backend component; independent Conformance and Console consumption,
other service predicates, forwarding/resources and full M1 remain open.
