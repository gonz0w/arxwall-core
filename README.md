# Arxwall

An OpenBSD network firewall with a Go control service and a Go/HTMX console.
It protects network boundaries, explains effective access, and makes changes
recoverable. It runs independently of Horvium NAS and BSD Cloud; integrations
with those projects are optional.

Product identity: Arxwall, selected by the maintainer on 2026-10-08.
The product repository is `arxwall-core`: Core remains at the root, Console is
in `console/`, and Conformance is in `conformance/`. Their existing Go module
identities and separate binaries are retained. See the
[repository decision](docs/adr/0028-product-repository.md) and
[migration guide](docs/engineering/repository-consolidation.md).
License: BSD-3-Clause. Development repositories remain private until a deliberate
public release. Current phase: M1 native observation and read-boundary development.
Selected native security primitives have component evidence; complete firewall
product qualification remains open.

On an isolated commissioned appliance, use [Access → Firewall changes](docs/engineering/firewall-changes.md)
to review the actual policy and hand authorization to the LAN verifier.
Both change credentials and the relay are opt-in. Run the relay in the
foreground or [under supervision](docs/engineering/firewall-changes.md#supervise-the-change-relay)
after recovery-first boot.

[Prepare a gateway draft](docs/engineering/gateway-setup.md) in
**Networks → Gateway setup** or with `arxwallctl gateway`. Check subnets,
DHCP pools, DNS and time endpoints, translation and zone access without
changing the running firewall. [Reopen a saved draft](docs/engineering/gateway-setup.md#edit-dhcp-and-dns-in-an-existing-policy)
to edit DHCP and DNS and compare the proposed policy offline.

[Try editing firewall rules offline](docs/engineering/firewall-drafts.md)
with `arxwallctl draft`. The walkthrough adds a LAN-to-DMZ exception, reviews
its position and disables it without connecting to a gateway. A second
example checks a declared IPv4 port forward and shows what happens when
a local listener conflicts with it. Use [`draft access`](docs/engineering/firewall-drafts.md#which-rule-wins)
to see which rule decides a fresh connection and how moving the exception
changes the result.

The [OpenBSD 8.0 package source](packaging/openbsd/README.md) includes the
guardian and initial commissioning recipe. Installed guardian and recovery-first
boot entries refuse writable startup until qualified. See the [M2 design and
acceptance cases](docs/milestones/M2/README.md).

The scoped [unbound policy model](docs/milestones/M2/policy-model-v1.md) adds
strict candidate parsing and canonical identity. Filter, static source-NAT and
linked publication source previews are available; native qualification and activation remain
unavailable.
The [policy intent change review](docs/milestones/M2/policy-change-review.md)
compares complete supplied objects and exact access-rule positions before and
after a change. It supplies no current-authority or effective-exposure analysis.
The [explicit-deny sample preview](docs/milestones/M2/bounded-logging/EDD.md)
adds a separate source compiler profile with at most 32 adjacent denial samplers
and exact selector-to-rule metadata. PF_MATCH samples do not establish final
packet disposition, a strict kernel-rate bound or usable bounded runtime logging.
Sink ownership, native reader/privacy/generation/pressure and activation remain
unqualified; the existing compiler profiles still refuse bounded-log intent.
The maintainer adopted the [fixed guardian and confirmed-only/pre-arm semantics](docs/adr/0030-pflog-metadata-reader-boundary.md)
on 2026-10-21. Actual installed-map authority, complete old-producer lineage and
native proof remain mandatory; no capture execution or runtime grant is authorized.

## Start developing

```sh
make tools go-toolchain
make -C console tools go-toolchain
make -C conformance tools go-toolchain
make hooks
make monorepo-source
make monorepo-full
```

Python 3.14.7 and Go 1.27.2 are the initial pinned development baseline, matching
FWS. Development tools install in ignored `.tools/`; host packages and OpenBSD
services are unchanged. macOS ARM64 and Linux AMD64 support the complete pinned bootstrap.
Other development hosts need reviewed matching artifact pins. Native OpenBSD AMD64 is the first product qualification target.
The Go smoke executable checks toolchain/build wiring only.

The [development startup guide](docs/engineering/development-startup.md) builds
explicit foreground Core and its authenticated JSON CLI. Full appliance startup
and M1 acceptance remain separate qualification work.

Start with the [development guide](docs/engineering/development.md),
[product specification](docs/product/PRD.md), [roadmap](docs/milestones/ROADMAP.md),
and [M1 implementation packet](docs/milestones/M1/README.md). The
[disposable native research launcher](tools/native-spike/README.md) begins the
observation/privilege/sandbox spike; it is not a production helper.
[Native findings](docs/research/M1/native-observation-2026-10-08.md) record the
initial tested candidate and remaining qualification work.
The [base-libc binding evidence](docs/research/M1/native-bindings-2026-10-08.md)
qualifies caller-identity and selected in-process confinement paths separately.
The [PF helper evidence](docs/research/M1/pf-helper-2026-10-08.md) qualifies the
first bounded, caller-verified PF status operation after permanent privilege drop.
The [inventory evidence](docs/research/M1/inventory-2026-10-08.md) qualifies
selected unprivileged OS, interface/address/counter and numeric route reads.
The [cache evidence](docs/research/M1/cache-2026-10-08.md) qualifies synthetic
generation, freshness and scheduler behavior on the disposable native target.
The [management evidence](docs/research/M1/management-2026-10-08.md) qualifies
the loopback backend API and authentication component with synthetic observations.
The [development startup evidence](docs/research/M1/startup-2026-10-08.md)
qualifies actual native CGo inventory/cache/API/CLI flow and scoped restart behavior.
The [PF composition evidence](docs/research/M1/pf-composition-2026-10-08.md)
qualifies aggregate PF observations through the shared cache/API/CLI, including
native client boundaries and helper outage/recovery in explicit development mode.
The [labelled PF rule reader design](docs/adr/0013-pf-labelled-rule-reader.md)
and [Test Design](docs/milestones/M1/pf-rules-TDD.md) scope a subsequent native
component. `make native-rules` exercises fixed main-ruleset reads, ticket cleanup,
read-only mutation refusal and independent counters in the disposable VM. Its
private helper transport and public views remain subsequent work. Rule reads are
blocked by OpenBSD's `pf` pledge; the native component collects after privilege
drop and empty unveil, before closing PF and pledging for output. It requires a
separately reviewed worker/broker and cannot run in the current pledged helper.
The [native rule reader evidence](docs/research/M1/pf-rules-2026-10-10.md)
records the qualified component, the independently verified pledge limitation
and the unchanged existing helper boundary.
The [fixed rule worker architecture](docs/adr/0014-pf-rule-worker-boundary.md)
and [Test Design](docs/milestones/M1/pf-worker-TDD.md) explore an exec-persistent
jail, clean capability handoff and bounded supervision. `make native-worker`
exercises static base-C primitives and all existing rule/helper regressions.
It is not a product broker or Go/CGo jail qualification.
The [native worker architecture evidence](docs/research/M1/pf-worker-2026-10-10.md)
records the qualified C primitives and explicit remaining startup/transport work.
The [jailed Go/CGo rule collector](docs/adr/0015-jailed-go-pf-rule-worker.md)
and [Test Design](docs/milestones/M1/pf-go-worker-TDD.md) add fixed inherited PF
ownership and a bounded canonical private frame. `make native-go-worker` tests
static native startup, actual counters and group/deadline/resource failure fixtures.
It does not install a production supervisor or expose rule counters publicly.
The [native Go worker evidence](docs/research/M1/pf-go-worker-2026-10-10.md)
records the qualified static startup/counter/failure boundary and remaining work.
The [pre-runtime startup validation](docs/adr/0016-rule-worker-startup-validation.md)
and [Test Design](docs/milestones/M1/pf-worker-startup-TDD.md) add fixed root-owned
jail/executable checks and nonblocking supervisor ownership. `make native-worker-startup`
exercises refusal fixtures, descriptor-selected jail entry and actual Go counters;
production supervision, recovery policy and caller transport remain subsequent work.
The [native startup evidence](docs/research/M1/pf-worker-startup-2026-10-10.md)
records seven passing probe groups, refusal/ownership checks and remaining scope.
The [fixed foreground supervisor](docs/adr/0017-fixed-rule-worker-supervision.md)
and [Test Design](docs/milestones/M1/pf-supervision-TDD.md) connect the validated
C entry to a static dual-role Go/CGo image. `make native-rule-supervision` checks
complete bounded output, successful exit and resolved group cleanup before facts.
Service packaging, recovery policy and caller-verified transport remain open.
The [native supervision evidence](docs/research/M1/pf-supervision-2026-10-10.md)
records eight passing groups, the rejected initial candidate and exact tested inputs.
The [connected rule transport](docs/adr/0018-connected-pf-rule-transport.md)
and [Test Design](docs/milestones/M1/pf-transport-TDD.md) add fixed caller/request
admission before PF and a bounded connected Go client. `make native-rule-transport`
checks the component plus all preceding worker/helper gates. Listener/service
lifecycle, recovery and public rule integration remain subsequent work.
The [native connected transport evidence](docs/research/M1/pf-transport-2026-10-10.md)
records nine passing groups, actual counters and explicit component limits.
The [fixed foreground listener](docs/adr/0019-fixed-rule-listener-dispatch.md)
and [Test Design](docs/milestones/M1/pf-listener-TDD.md) scope safe fixed socket
ownership, serialized fresh execution and a persistent dispatch interlock.
`make native-rule-listener` checks this component and all preceding native gates.
Installed services/accounts, automatic recovery and public rule views remain open.
The [native listener evidence](docs/research/M1/pf-listener-2026-10-10.md)
records ten passing groups, serialized actual reads and retained process-death
interlocks at the final signed candidate. It does not qualify installed services,
automated recovery or power-loss durability.
The [counter history evidence](docs/research/M1/counter-history-2026-10-09.md)
qualifies the bounded internal history cache with exact deltas and explicit gaps
using synthetic observations on native OpenBSD. Public history transport was
outside that cache checkpoint.
The [history transport evidence](docs/research/M1/history-management-2026-10-09.md)
qualifies actual CGo counter/cache/history/API/CLI composition, exact public
samples/deltas, pinned reads and history restart expiry on disposable OpenBSD.
Accessible Console traffic charts remain subsequent work.
The first product milestone observes a disposable OpenBSD VM through a bounded
native helper and an authenticated read-only console. Do not install development
builds on the existing OPNsense appliance or migrate the live network.

## Independent components

- Core owns policy, configuration, native integration, management contracts,
  collection, and recovery.
- Console is an ordinary management client with its own release cycle. It never
  runs privileged commands or writes OpenBSD configuration directly.
- Conformance verifies public behavior using disposable fixtures and independent
  network clients. It does not import Core internals.

The [selected identity](docs/product/identity.md) and authoritative program design
live in this repository's `docs/`. [Bootstrap status](docs/engineering/bootstrap-status.md)
records local CI runner setup and validation. Every
post-bootstrap change uses a signed, DCO-signed-off topic branch and open PR.
Maintainer review and merge are deliberate; explicit owner authorization and
unchanged required checks remain necessary.

## Design entry points

- [Basic gateway defaults](docs/product/base-profile.md)
- [Architecture](docs/architecture/baseline.md)
- [Security model](docs/security/threat-model.md)
- [Open-source research](docs/research/firewall-survey.md)
- [Native capability map](docs/research/openbsd-capabilities.md)
- [Compatibility and evidence](docs/compatibility/matrix.md)
- [Dependency policy](docs/engineering/dependency-policy.md)
- [UI baseline](docs/ui/baseline.md)
- [Dashboard roadmap](docs/milestones/dashboard-roadmap.md)
- [Dashboard design and acceptance targets](docs/ui/dashboard-design.md)
- [One-interface traffic implementation packet](docs/milestones/M1/traffic-dashboard/README.md)
- [Proposed base-service process observation packet](docs/milestones/M1/services/README.md)
- [Functional service-health scope and research gate](docs/milestones/M1/service-health/README.md)
- [Release-pinned native ntpd status experiment](tools/native-ntpd-protocol/README.md)
- [Reviewed ntpd privilege boundary](docs/adr/0024-ntpd-status-read-boundary.md) and [named-check contract](docs/contracts/service-checks-v1.md)
- [Decisions](docs/adr/0001-program-boundaries.md)

The [cached public rule observations design](docs/adr/0020-pf-rule-observations.md),
[contract](docs/contracts/pf-rules-v1.md) and
[Test Design](docs/milestones/M1/pf-rule-observations-TDD.md) connect the fixed
foreground listener to Core's shared cache and authenticated API/CLI. Explicit
`--pf-rules` selects the fixed reader; scope, exact counter strings and missing/
stale facts remain visible. `make native-rule-observations` requires actual
listener/cache/API/CLI agreement plus all prior listener gates. Console views,
installed services and full M1 acceptance remain subsequent work.

[Native public rule evidence](docs/research/M1/pf-rule-observations-2026-10-10.md)
records fifteen passing groups at the corrected signed candidate, exact source
inputs, the rejected equal-counter oracle attempt, retained failure interlocks
and unchanged base/teardown checks.

[Console rule views](https://github.com/gonz0w/arxwall-console/blob/main/docs/research/M1/console-rules-2026-10-10.md)
and [independent rule composition](https://github.com/gonz0w/arxwall-conformance/blob/main/docs/research/M1/rule-conformance-2026-10-10.md)
now provide scoped API/CLI/HTML and missing/stale/paging/restart evidence. Historical
checkpoint limitations above remain attached to their named candidates. Complete
M1 acceptance is tracked in [Core issue #2](https://github.com/gonz0w/arxwall-core/issues/2).
The [one-interface traffic packet](docs/milestones/M1/traffic-dashboard/README.md)
is reviewed in [PR23](https://github.com/gonz0w/arxwall-core/pull/23);
implementation and remaining qualification are in the GitHub queue.

Live work is tracked in the [shared GitHub project](https://github.com/users/gonz0w/projects/1)
and [roadmap index](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/github-roadmap-index.md).
Reviewed specifications and candidate-specific evidence remain in Git.

[Chart CSP diagnostics](docs/research/M1/chart-csp-diagnostics-2026-10-11.md)
record partial synthetic research and the remaining failed strict/browser gates.

The [base-service process contract](docs/contracts/services-v1.md) adds a fixed
12-name host-wide process observation section to the existing cache. Development
CLI `arxwallctl --state-dir ABS services` reads that section, with optional exact
`--generation`. Process presence includes stopped/zombie matches; enablement and
functional health remain unknown. Failed reads show missing or retained stale
facts, never fresh zero counts. No service-control operation is provided.
The [native runtime evidence](docs/research/M1/service-observations-2026-10-10.md)
qualifies the identified Core component candidate and records the remaining
consumer, resource, forwarding, functional-health and full M1 gates.

The [transport descriptor-send evidence correction](docs/research/M1/transport-rights-evidence-2026-10-14.md)
qualifies actual request/reply sends, feasible admission pressure and the separate
kernel send limit at a fresh candidate. Historical 128-right component results
do not establish delivery; public conformance and full M1 remain separate.

### Compare service observations from one generation

On a [provisioned disposable OpenBSD 8.0 observer](packaging/openbsd/README.md#disposable-80-observation-variant),
run the following as `_arxobserve`. Read `observation.generation` from the
first response and replace `GENERATION` with that value in the second command.

```sh
arxwallctl --state-dir /var/db/arxwall-observe service-readiness
arxwallctl --state-dir /var/db/arxwall-observe --generation GENERATION service-checks
```

These commands read the cache. If a generation expires (HTTP 410), restart
the comparison from the first command. Even within one generation, each
section can retain facts from a different time. Check `section.state`,
`latest_status` and `facts_completed` before interpreting the results.

| Operation | What the evidence tells you |
| --- | --- |
| [service-readiness](docs/milestones/M1/service-health/installed80.md) | Whether a matching executable held a specific local endpoint. A stopped process can still hold a socket. |
| [service-checks](docs/contracts/service-checks-v1.md) | Whether the local ntpd daemon reported synchronization. |

The separate [services](docs/contracts/services-v1.md) process inventory
uses the unprivileged inventory collector on OpenBSD 7.9 and 8.0 amd64
with CGo. The aggregate PF status helper admits the same releases. Its
socket and lifecycle remain operator-owned. PF rule enumeration retains
its separate 7.9 gate. These component checks do not qualify an appliance.
Missing process counts tell you nothing about whether a daemon is running.

The [synthetic mixed readiness sample](docs/milestones/M1/service-health/service-readiness-v1.json)
has a count of eleven. Only sshd and syslogd satisfied their checks. The
other nine results are unknown. In `timeout_retains_mixed`, those same two
results are stale. Neither response proves that a client can log in or that
a log message reached its destination. Ordinary builds report endpoint
collection as `not-collected`.

### Development ntpd reader

The [fixed ntpd reader](native/ntpd-status/README.md) and
[named service checks contract](docs/contracts/service-checks-v1.md) implement
an explicit development `--ntpd-status` collection option. It reads one local
synchronization predicate through a permanently dropped C reader, never a generic
service-health verdict. CLI `arxwallctl --state-dir ABS service-checks` reads the
same cache with optional exact generation. Unconfigured collection is unknown;
failed later reads retain stale evidence. `make native-ntpd-status` exercises the
component in the owned isolated VM; it does not enable an installed service or
qualify complete M1. Independent consumers/forwarding/resource work remains open.

The [ntpd component evidence](docs/research/M1/ntpd-status-component-2026-10-15.md)
records native reader/cache/API/CLI qualification at its exact signed candidate,
including initialization, descriptor delivery/pressure, stale failures, explicit
recovery and all four unqualified earlier attempts. Independent consumers,
forwarding/resources, installed-service recovery and full M1 remain open.

### Policy and change safety

The [M2 policy and change-safety packet](docs/milestones/M2/README.md) proposes
typed access/NAT intent, explicit PF ownership and independent recovery contracts
under Core #44. It is for maintainer review; M1 remains read-only, and no mutation
endpoint, privileged helper, service or native qualification is added.

[F-L01/1 filter preview](docs/milestones/M2/filter-preview-lowering.md) consumes
immutable typed policy plus explicitly declared static facts and produces detached
PF text and a canonical review with source intent, exclusions, identities and
coverage gaps. It uses the adopted stock-PF baseline; stronger control guarantees
remain [long-term backlog #97](https://github.com/gonz0w/arxwall-core/issues/97).
This source component performs no native observation, parse, activation or I/O.
Native flow/resource qualification and Core #45 verifier/recovery gates remain
open. It provides no apply/confirm endpoint or deployment permission.

[F-S01/1 source-NAT preview](docs/milestones/M2/source-nat-preview.md) extends that
same compiler with explicit static IPv4 TCP/UDP source translation on authorized
egress passes. NAT/non-NAT source partitions preserve existing access intent;
translation grants no new permission. Native state/port/traffic
proof, observed topology, verifier, activation and recovery remain unavailable.

[F-P01/1 publication preview](docs/milestones/M2/publication-preview.md) adds linked
static IPv4 TCP/UDP destination translation with declared listener/conflict review.
It preserves ordinary post-translation access, including directly routed target
traffic, and refuses any earlier matching-rule overlap rather than trimming a
publication. It creates no listener or implicit allow. Declared mapping review
does not establish observed public exposure or native readiness.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Arxwall Core.
