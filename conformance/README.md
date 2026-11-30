# Arxwall Conformance

The [active refresh/read cohort](docs/testing/M1-active-request-cohort.md) groups
authenticated coalesced/throttled refreshes and immutable selected pages during
the fixed stalled-worker dispatch in `make native-rules`. Native qualification
is recorded in the [candidate receipt](docs/research/M1/active-request-cohort-conformance-2026-10-14.md); sustained resource budgets and full M1 remain open.

The [public worker failure matrix](docs/testing/M1-public-worker-failures.md)
extends `make native-rules` with five denied-worker cases through the listener,
shared cache/API/CLI/Console, retained interlocks and explicitly reconciled owned
fixtures. The [native receipt](docs/research/M1/public-worker-failure-conformance-2026-10-13.md)
records the tested candidate and limits separately from portable checks.

The [fixed worker failure matrix](docs/testing/M1-worker-failure-matrix.md)
groups stalled/noisy/failed-exit/malformed and descendant fixtures, independent
identity cleanup and native recovery brackets into one deliverable under #17.
`make native-rules` requires this matrix alongside existing composition gates;
the [native receipt](docs/research/M1/worker-failure-conformance-2026-10-13.md)
records its tested candidates and limits separately from portable checks.

This is the conformance component of the OpenBSD Arxwall product repository. The maintainer selected Arxwall as the product name on 2026-10-08. Current phase: repository
M1 independent read-composition checker in development. This increment verifies
public API, CLI and Console HTTP forms; it does not establish full M1 acceptance
or appliance support.

Core holds the canonical product, architecture, security, roadmap and M1 PRD/EDD/
Test Design documents. From this directory, read the
[Core packet](../docs/milestones/M1/README.md) before implementation.
The [migration guide](../docs/engineering/repository-consolidation.md) explains
all-component checks, retained histories and separate native qualification.

The [native history clock Test Design](docs/testing/M1-native-history-clock.md)
adds fixed disposable guest rollback/restoration and exact public future-frame/
gap/prefix checks to `make native-history`. Candidate-specific native evidence is
required; product operations stay read-only and full M1 acceptance remains open.
The [2026-10-16 scoped native result](docs/research/M1/history-clock-conformance-2026-10-16.md)
records all 34 history checks, the Core wall-window correction and three
unqualified attempts. Core #88 and Conformance #99 were maintainer-merged on 2026-10-18;
the receipt retains its originally executed candidates.

From the product root:

```sh
cd conformance
make tools go-toolchain
make check lint test secrets go-check
```

Use Python 3.14.7 and pinned Go 1.27.2. The foundation smoke program checks build
wiring only. Local pinned tooling uses `.tools/`; no system service is installed.
See [development](docs/engineering/development.md), [architecture](docs/architecture.md)
and [test strategy](docs/testing/strategy.md). All changes use signed/DCO PRs;
leave them open for maintainer review. License: BSD-3-Clause.

Core's [dashboard roadmap](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/dashboard-roadmap.md)
and [design/acceptance targets](https://github.com/gonz0w/arxwall-core/blob/main/docs/ui/dashboard-design.md) own
future uPlot scope and stable DASH requirement/test IDs. This is planning only;
existing contract/HTML/SVG/fragment oracles and qualification remain unchanged.
Real-browser execution and native performance need separate candidate evidence.

See the [read checker guide](docs/engineering/read-checker.md) and its
[test design](docs/testing/M1-read-composition.md) for candidate selection,
native qualification and remaining acceptance gaps.
The [native read-composition evidence](docs/research/M1/read-composition-2026-10-08.md)
records the first scoped pass on OpenBSD 7.9 AMD64.

[Bootstrap status](docs/engineering/bootstrap-status.md) records local CI runner setup and validation.

[History conformance](docs/decisions/0002-independent-history-checker.md) adds
independent API/CLI/HTML checks, exact integer rate oracles and explicitly
synthetic compiled-Console chart/table fixtures. Full M1 acceptance remains open.
The [native history receipt](docs/research/M1/history-conformance-2026-10-09.md)
records fourteen mandatory composition checks and the independent component
suite passing at exact three-repository revisions.

[Independent aggregate PF conformance](docs/testing/M1-pf-composition.md) adds
helper denials, native PF/API/CLI/HTML parity, outage/recovery and expiry checks
to the disposable qualification target. Native evidence is recorded separately.
The [PF qualification receipt](docs/research/M1/pf-conformance-2026-10-10.md)
records both native composition groups and all independent component passes.

[Manual enhancement conformance](docs/research/M1/htmx-conformance-2026-10-10.md)
records the reviewed local-script oracle, selected fragments and paired native
Core/CLI/Console/PF qualification.

[Independent labelled rule conformance](docs/testing/M1-rule-composition.md) adds
numbered native counter oracles, complete paged API/CLI/HTML parity and disposable
listener outage/interlock/restart checks through `make native-rules`.
The [rule qualification receipt](docs/research/M1/rule-conformance-2026-10-10.md)
records 26 component passes, sixteen ordinary checks and nine native rule checks.

[Ordinary traffic-window qualification](docs/testing/M1-traffic-window.md) adds
independent whole-interval summaries, clipped windows and source selection
to the compiled Console checks. Enhanced charts and full M1 remain open.

The [ordinary-window composition receipt](docs/research/M1/traffic-window-conformance-2026-10-10.md)
records the signed candidates and scoped native component/read/PF passes.

Live work is tracked in the [shared GitHub project](https://github.com/users/gonz0w/projects/1)
and [roadmap index](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/github-roadmap-index.md).
Reviewed specifications and candidate-specific evidence remain in Git.

[Independent forwarding peer fixture](docs/testing/M1-forwarding-peer-fixture.md)
adds three isolated OpenBSD guests and real dual-stack new/established TCP controls
through `make native-forwarding`. Product management-failure acceptance remains
separate. The [native fixture receipt](docs/research/M1/forwarding-fixture-2026-10-11.md)
records the exact qualified candidate, failed attempts and remaining acceptance.
The [main-ruleset version receipt](docs/research/M1/pf-version-forwarding-2026-10-11.md)
adds native read/reload controls and unchanged active version through the same
dual-stack traffic gates. Actual management-failure acceptance remains open.

[Independent service composition](docs/testing/M1-service-composition.md) adds
KERN_PROC count oracles, private-jail failure/retention cases and API/CLI checks
through `make native-services`. Native qualification is recorded separately.

The [service composition receipt](docs/research/M1/service-conformance-2026-10-11.md)
records independent native counts, public API/CLI failure/expiry checks, failed
fixture attempts, exact candidates and remaining M1 acceptance gaps.

[Core failure/forwarding test design](docs/testing/M1-core-forwarding-failure.md)
adds actual unprivileged Core kill/restart to the isolated dual-stack peer fixture.
Its bounded candidate evidence does not close full management-failure acceptance.

[Console failure/forwarding test design](docs/testing/M1-console-forwarding-failure.md)
adds actual Console kill/restart and browser-session recovery during isolated
dual-stack forwarding, while native Core API/CLI remain available.

The [Console failure/forwarding receipt](docs/research/M1/console-forwarding-failure-2026-10-11.md)
records actual Console/session recovery, same-Core continuity, both 1,800-echo
streams, outage/recovery flows, preservation and cleanup at exact candidates.
Helper failure and full M1 acceptance remain open.

[Aggregate PF helper failure/forwarding test design](docs/testing/M1-pf-forwarding-failure.md)
adds owned helper SIGKILL, honest retained PF observations and explicit socket
reconciliation/restart while same-Core native API/CLI and dual-stack traffic continue.
Native qualification and remaining helper boundaries are recorded separately.

The [aggregate PF helper failure/forwarding receipt](docs/research/M1/pf-forwarding-failure-2026-10-11.md)
records actual helper death, honest same-Core retention, explicit native recovery,
both 1,800-echo streams, outage/recovery flows, preservation and owned cleanup.
Rule-listener/worker failure and full M1 acceptance remain open.

[Idle rule-listener failure/forwarding test design](docs/testing/M1-rules-forwarding-failure.md)
adds `make native-forwarding-rules`: actual fixed listener/static Go worker failure,
honest retained rule facts, and explicit empty-marker socket reconciliation during
dual-stack forwarding. Interrupted dispatch/worker failures remain separate.

The [idle rule-listener failure/forwarding receipt](docs/research/M1/rules-forwarding-failure-2026-10-11.md)
binds actual listener death, complete honest stale/recovered rule API/CLI facts,
empty-marker recovery, all forwarding/preservation checks and owned cleanup to
the exact native candidate. Parent #16 and full M1 acceptance remain open.

[Interrupted real admission/forwarding test design](docs/testing/M1-admission-forwarding-failure.md)
adds `make native-forwarding-admission`: owned listener death during real held
admission, retained interlock, bounded natural no-fact cleanup and explicit
disposable marker reconciliation. Active worker failure remains separate.

The [interrupted admission/forwarding receipt](docs/research/M1/admission-forwarding-failure-2026-10-11.md)
binds observed live admission, bounded no-fact cleanup, marked startup refusal
and explicit fixture recovery to signed native candidates. Both 1,800-echo streams,
all outage/recovery flows, preservation and owned cleanup passed. Active worker
interruption, parent #16 and full M1 acceptance remain open.

[Independent native route topology](docs/testing/M1-native-route-topology.md)
adds base route(8) before/after oracles, every generation-bound API/CLI page and
row-specific full/fragment Console checks to `make native-read`. Raw-counter and
induced history failure qualification remain separate.

The [native route topology receipt](docs/research/M1/route-topology-conformance-2026-10-11.md)
records all 8 IPv4 and 14 IPv6 routes, every API/CLI and full/fragment HTML page,
18 ordinary checks, seven aggregate PF checks, preservation and owned cleanup at
the exact three-repository candidates. Parent #15 and full M1 remain open.

[Independent native raw byte counters](docs/testing/M1-native-byte-counters.md)
adds a base-C getifaddrs source, timestamped before/after brackets, every raw
counter API/CLI/full/fragment page and exact row/history-link checks to
`make native-read`. Native qualification is recorded separately; induced native
history faults and full M1 remain open.

[Native history failure Test Design](docs/testing/M1-native-history-failures.md)
adds private-jail execute denial, timeout, partial malformed output and same-Core
recovery through `make native-history`. Native evidence is recorded separately;
reset/recreation/identity/timing induction and full M1 remain open.

The [native history failure receipt](docs/research/M1/history-failure-conformance-2026-10-11.md)
records honest missing/stale counter gaps, independent recovery brackets, exact
API/CLI/full/fragment history and owned cleanup at frozen candidates. Two failed
attempts and the repaired base-read fixture remain documented. Parent #15 and
native reset/recreation/identity/clock-change qualification remain open.

[Native delayed-sampling Test Design](docs/testing/M1-native-history-timing.md)
extends `make native-history` with observed suspension of the test-owned Core,
an exact first post-pause timing gap and continuous resumption. Qualification
requires all nine fault/timing checks; historical seven-check receipts retain
their original candidate scope. Native evidence is recorded separately.

The [native timing-gap receipt](docs/research/M1/history-timing-conformance-2026-10-11.md)
records the observed 35-second owned Core suspension, exact first delayed sample,
preserved raw totals, honest timing gap and continuous resumption across pinned
API/CLI/full/fragment views. All nine fault/timing checks and preservation/cleanup
gates passed at frozen signed candidates. Parent #15 and full M1 remain open.

[Native unavailable-identity Test Design](docs/testing/M1-native-history-identity.md)
extends `make native-history` to denied reads of the private jail's copied
ifconfig while native counters remain ready. Retained inventory must not become
new sample identity; recovery must establish a baseline before rates resume.
That profile requires all twelve fault/timing/identity checks. Native
evidence is recorded separately; earlier receipts keep their original scope.

The [native unavailable-identity receipt](docs/research/M1/history-identity-conformance-2026-10-12.md)
qualifies actual copied-ifconfig execute denial with ready independently bracketed
counters, exact retained interface inventory, null new history identity/delta,
pinned views and exact first baseline/continuous recovery. All twelve history
checks, 73 component groups, 19 ordinary and seven PF checks and mandatory
preservation/authority/restoration/cleanup gates passed at the recorded frozen
candidates. Native resets, interface recreation/identity changes and full M1
remain separate; historical receipts retain their original scope.

[Native startup-identity Test Design](docs/testing/M1-native-history-initial-identity.md)
extends `make native-history` with a fresh Core/cache context, denied first
interface reads and independently bracketed sequence-one native counters.
Missing inventory cannot become invented zero or sample identity; recovery must
select the exact first baseline before continuous deltas. That profile
requires all fifteen named checks. Native evidence is recorded separately;
historical receipts retain their original candidate scope.

The [native startup-identity receipt](docs/research/M1/history-initial-identity-conformance-2026-10-12.md)
qualifies a fresh Core's sequence-one native counters with missing identity
inventory, all initial gaps and exact pinned prefixes, then first-baseline and
continuous recovery. All fifteen history checks, 79 component groups, 19 ordinary
and seven PF checks and mandatory preservation/authority/restoration/cleanup gates
passed across 252 frozen inputs. The failed first candidate remains recorded;
the fixture now waits through startup-pending status before selecting sequence
one. Native reset/recreation/identity changes and full M1 remain separate.

[Native MTU identity transition Test Design](docs/testing/M1-native-history-mtu.md)
extends `make native-history` with fixed disposable lo0 MTU change/restoration,
exact first identity gaps and subsequent continuous source comparisons. The wider
profile requires eighteen checks and complete native loopback restoration.
Earlier fifteen-check evidence retains its original scope; product operations
remain read-only. Native qualification is recorded separately.

The [native MTU identity receipt](docs/research/M1/history-mtu-conformance-2026-10-12.md)
qualifies real disposable lo0 MTU change/restoration, exact first identity gaps,
independent kernel index/MTU and counter brackets, every subsequent continuous
source pair and pinned API/CLI/full/fragment Console views. All eighteen history
checks, 85 component groups, 19 ordinary and seven PF checks, native loopback
restoration and all preservation/authority/cleanup gates passed across 255 frozen
inputs. The first failed candidate is retained; the signed repair anchors fresh
native reads after an in-flight periodic collection. Native reset, recreation and
other identity/clock cases and full M1 remain separate.

[Native interface recreation Test Design](docs/testing/M1-native-history-recreation.md)
extends `make native-history` with fixed owned lo1 creation, genuine native zero,
observed disappearance and recreation. Exact first baseline/gap publications,
continuous zero source pairs and pinned API/CLI/compiled Console views are required.
The wider profile requires twenty-two ordered checks, ownership refusals, absent
interface/marker cleanup and complete native interface configuration restoration.
Earlier evidence retains its original scope; native qualification is recorded
separately, and parent #15 remains open.

The [native recreation receipt](docs/research/M1/history-recreation-conformance-2026-10-12.md)
qualifies genuine zero on fixed owned lo1, exact first creation/disappearance/
recreation, repeated null gaps and adjacent continuous zero source pairs across
pinned API/CLI/full/fragment Console views. All 22 history checks, 91 component
groups, 19 ordinary and seven PF checks passed across 260 frozen inputs, with
ownership/refusal/restoration/preservation/cleanup gates and original native
interface/lo0 configuration hashes restored. The failed first candidate is
retained; exact counter recovery now stops the owned idle Core before restoring
the copied seam and selecting the first baseline. Native nonzero counter reset,
other identity/clock cases and full M1 remain separate.

[Native interface flags Test Design](docs/testing/M1-native-history-flags.md)
extends `make native-history` with fixed disposable lo0 flag change/restoration,
a separate unprivileged native ioctl oracle, exact first identity gaps and every
continuous source pair across pinned API/CLI/compiled Console views. The wider
profile requires 25 ordered checks, authority refusals and complete interface
configuration restoration. Earlier receipts retain their executed scope; parent #15 remains open.

The [native interface flags receipt](docs/research/M1/history-flags-conformance-2026-10-12.md)
qualifies actual lo0 IFF_DEBUG change/restoration, full common-plus-extended native
flags comparisons, exact first identity gaps, every continuous source pair and
pinned API/CLI/compiled Console views. All 25 history checks, 96 component groups,
19 ordinary and seven PF checks passed across 264 frozen inputs, with all mandatory
authority/refusal/restoration/preservation/cleanup/VM/base/source gates. Original
complete interface/lo0 configuration hashes were restored. Both failed candidates
are retained; signed repairs compare extended flags and verify old native identity
inside the owned pause, moving pinned-view checks after mutation. Nonzero reset,
other identity/clock cases and full M1 remain separate.

[Native counter command failure Test Design](docs/testing/M1-native-counter-command-failures.md)
extends the disposable history profile with oversized stdout/stderr and a
nonzero exit after actual native counter rows. Honest retained facts/null gaps,
bounded attempt/owned child cleanup and baseline-before-rate recovery are required.
The wider receipt requires 28 checks and a fixed-emission authority preflight;
historical receipts retain their executed scope. Native evidence is separate.

The [native counter command failure receipt](docs/research/M1/history-command-failure-conformance-2026-10-12.md)
records actual native stdout/stderr limits and nonzero exit, distinct statuses,
exact retained facts/null history, bounded attempts and observed owned child
cleanup, then first-baseline/continuous recovery. All 28 history checks, 98 native
component groups, 19 ordinary and seven PF checks and mandatory preservation/
restoration/authority/VM/base/source gates passed across 266 frozen inputs.
The first failed candidate and signed predecessor-status repair are retained.
Concurrent/confinement/resource/remaining native cases and full M1 stay open.

[Native read/refresh pressure Test Design](docs/testing/M1-native-read-refresh-pressure.md)
extends the disposable history profile with ten concurrent pinned readers and
three simultaneous refreshes inside an independently observed active native
collection. A fixed command-start ledger, honest coalescing/throttling, exact
first timeout gap and native baseline-before-rate recovery are required. The wider
receipt requires 30 checks and ledger authority/restoration gates. Native evidence
is separate; sustained concurrency/resources and full M1 remain open.

The [native read/refresh pressure receipt](docs/research/M1/history-read-refresh-pressure-conformance-2026-10-12.md)
qualifies ten pinned readers (20 GETs) and three refresh requests inside one active
native collection with exactly one independent counter-start ledger event, honest
coalescing/throttling, unchanged facts and exact timeout/baseline/continuous recovery.
All 30 history checks, 103 native component groups, 19 ordinary and seven PF checks
and mandatory ledger/authority/restoration/preservation/VM/base/source gates passed
across 268 frozen inputs. Three failed candidates are retained with signed setup/
composition/identity-transition repairs; original interface/lo0 hashes and the empty
ledger were restored. Core #43, related #15/#17, sustained resource/stress and full
M1 acceptance remain open.

[Aggregate PF descriptor pressure and idle cleanup](docs/testing/M1-pf-descriptor-pressure.md)
adds sixteen fixed 64-descriptor denials, native descriptor-set restoration and
an authorized idle-session server deadline to `make native-read`. Its distinct
nine-check PF receipt requires all prior composition and preservation checks;
native qualification is recorded separately and broader stress remains open.

The [native descriptor/idle receipt](docs/research/M1/pf-descriptor-pressure-conformance-2026-10-12.md)
qualifies all sixteen 64-descriptor denials, per-round native slot restoration,
bounded authorized idle server closure and unchanged pinned PF views at frozen
signed candidates. All 105 native component groups, 19 ordinary and nine PF checks
and mandatory preservation/authority/cleanup/VM/base/source gates passed across
270 source inputs. This is finite functional cleanup; Core #43, Conformance #17
and full M1 remain open.

[PF caller UID denial through group socket access](docs/testing/M1-pf-peer-authority.md)
adds two fixed wrong-UID profiles with primary or supplementary socket-group
membership. Native connection, pre-request no-fact denial, bounded server EOF,
per-round helper health/descriptor restoration and unchanged pinned PF views
are mandatory. Its distinct eleven-check receipt requires all prior composition
and preservation checks; native qualification is recorded separately.

The [native group-access/caller-UID receipt](docs/research/M1/pf-peer-authority-conformance-2026-10-12.md)
qualifies all 32 pre-request denials and bounded server closures through primary
or supplementary socket-group access, per-round authorized health/descriptor
restoration and unchanged pinned PF views. All 110 native component groups,
19 ordinary and eleven PF checks passed across 275 frozen source inputs, with
mandatory preservation/authority/cleanup/VM/base/source gates. Two failed full
candidates and one staging failure are retained; the native EOF regression verifies
the exact close-on-exec/nonblocking receive input flags. Core #43, Conformance #17
and broader resource/confinement/stress/M1 acceptance remain open.

[Repeated malformed aggregate PF requests](docs/testing/M1-pf-malformed-requests.md)
adds twelve fixed authorized request vectors, four rounds each, canonical no-fact
denials and actual server EOF, per-round native helper health/descriptor restoration
and unchanged pinned public facts to `make native-read`. Successful pinned selections must also age honestly to
stale while
all immutable facts/attempts remain fixed. Its distinct thirteen-check
PF receipt retains all prior composition and preservation gates. Native evidence
is recorded separately; broader stress/confinement/resources and M1 remain open.

The [native malformed-request/freshness receipt](docs/research/M1/pf-malformed-request-conformance-2026-10-12.md)
qualifies all 48 no-fact denials with server EOF, per-round native health/descriptor
restoration and honest aged-stale presentation of the original successful selection.
All 116 native component groups, 19 ordinary and thirteen PF checks passed across
279 frozen inputs with preservation/authority/cleanup/VM/base/source gates. The
first failed candidate remains recorded; the signed conformance oracle repair
preserves immutable facts/attempts while validating contract-defined read-time
freshness. Product policy is unchanged. Core #43, Conformance #17 and full M1 remain open.

[Concurrent aggregate PF request Test Design](docs/testing/M1-pf-concurrent-requests.md)
adds eight authorized live seqpacket clients before any write, eight mixed cohorts
(64 exchanges), shared connect/exchange deadlines, actual server EOF and exact
same-helper descriptor restoration to `make native-read`. The strict fourteen-check
receipt retains every prior PF check; historical receipts keep their original scope.

The [native concurrency receipt](docs/research/M1/pf-concurrent-request-conformance-2026-10-12.md)
qualifies those cohorts and the eight-packet barrier/substituted-reply/extra-record/
withheld-closure oracle regressions at frozen signed candidates. Host and all native
component/ordinary/PF/authority/preservation/cleanup/VM/base/source gates passed.
Finite functional concurrency does not establish sustained load/resource budgets,
slow-client head-of-line behavior, active-worker interruption, full confinement,
forwarding/browser/hardware or full M1 acceptance. Core #43 and Conformance #17
remain open.

[Aggregate PF kernel sandbox Test Design](docs/testing/M1-pf-kernel-sandbox.md)
adds independent kernel observations of all saved/real/effective worker IDs,
empty groups, exact pledge and active locked unveil; native fstat checks the
retained read-only CLOEXEC /dev/pf capability before/after pressure and recovery.
The owned same-identity base-process negative control, native oracle preflight
and four refusals are mandatory. All fourteen previous PF gates remain required
by the strict fifteen-check receipt.

The [native sandbox receipt](docs/research/M1/pf-kernel-sandbox-conformance-2026-10-13.md)
qualifies this scope at frozen signed candidates, with host and native component/
ordinary/PF/authority/preservation/cleanup/VM/base/source gates passed. Exact
unveil paths, exhaustive syscall/ioctl denial, inherited-FD/hard-limit proof,
packaged-service confinement, sustained stress, worker interruption and full M1
remain open. Core #43 and Conformance #17 retain their broader criteria.

[Aggregate PF slow-client Test Design](docs/testing/M1-pf-slow-client.md) adds
four authorized idle/queued-read rounds with two live clients, a shared setup/
exchange budget, actual server EOF and exact same-helper descriptor restoration.
The strict sixteen-check receipt retains every prior PF gate, kernel restrictions
and pinned API/CLI/full Console facts. Existing serialized helper policy is unchanged.

The [native slow-client receipt](docs/research/M1/pf-slow-client-conformance-2026-10-13.md)
qualifies actual-helper recovery and owned transport substitutes for idle silence,
queued packets, optional timeout+EOF and rejected early/substituted/withheld closure.
Host and native component/ordinary/PF/oracle/authority/preservation/cleanup/VM/base/
source gates passed at frozen signed candidates. Finite two-client recovery does
not establish immediate service, sustained flood/slow-client/resource budgets,
active-worker interruption, full confinement, forwarding/browser/hardware or
full M1. Conformance #17 and Core #43 remain open.

[Accepted-idle-session PF helper fault Test Design](docs/testing/M1-pf-held-session-kill.md)
adds reciprocal native socket-peer proof, pending-client rechecks, a monotonic
pre-fault window and exact owned SIGKILL/EOF/reaping to `make native-read`.
The strict seventeen-check receipt retains every prior PF behavioral gate;
this fault supplies outage/stale/recovery and normal final SIGTERM remains required.

The [native accepted-session fault receipt](docs/research/M1/pf-held-session-kill-conformance-2026-10-13.md)
records same-Core exact stale facts/times and pinned API/CLI/full Console views,
explicit independently bracketed recovery, full helper kernel/capability checks
and owned lifecycle/authority/preservation/VM/base/source gates at signed candidates.
Private pointers and raw rows stay excluded. Active PF ioctl/rule-worker faults,
forwarding requalification, installed-service recovery, exhaustive confinement,
sustained resources and full M1 remain open. Conformance #17 and Core #43 retain
their broader criteria.

[Independent native resource-meter Test Design](docs/testing/M1-native-resource-meter.md)
adds root-only KERN_PROC RSS/page/CPU reads, allocation/live-and-joined-thread/
RUSAGE_SELF calibration, an owned ps/RSS/reaping bracket and actual identity-stable
Core/Console/PF sample pairs. The strict eighteen-check receipt retains every
prior PF behavior gate and adds mandatory meter calibration/authority checks.

The [native meter receipt](docs/research/M1/native-resource-meter-conformance-2026-10-13.md)
records controlled calibration values, actual candidate/tool/library/header inputs,
host and native component/ordinary/PF/authority/preservation/cleanup/VM/base/source
gates. Private birth identities and role rows stay excluded. This is prerequisite
research, not a passing performance budget: declared small/stress fixtures,
five-minute idle CPU, ten-reader p95, combined peak RSS and physical hardware remain
separate. Conformance #18 retains its #17 dependency and broader benchmark criteria.

[Service command failure Test Design](docs/testing/M1-service-command-failures.md)
extends `make native-services` with nine grouped failure/recovery cases, exact
fixture emission preflights, bounded attempts, retained API/CLI facts and observed
owned direct-child cleanup. Its distinct seventeen-check service receipt retains
all ordinary/PF/preservation gates; native evidence is recorded separately.

The [native service failure receipt](docs/research/M1/service-command-failure-conformance-2026-10-14.md)
records all seventeen service checks at exact signed candidates, including all nine
fault/recovery cases, owned transition/cleanup checks and mandatory ordinary/PF/
source/preservation/teardown gates. Both failed candidates remain recorded.
Functional health, wider confinement/resources/forwarding/browser and M1 stay open.

[Rule-listener caller denial Test Design](docs/testing/M1-rule-peer-denials.md)
groups three fixed credential profiles, repeated native filesystem-access/EOF
checks, a mixed prepared-caller cohort, exact listener descriptors/journal/socket
preservation and public/native resumption in one deliverable. The distinct
twenty-check rule profile retains all worker and ordinary gates. Native evidence
is recorded separately; wider M1 and sustained stress remain open.

The [native rule peer denial receipt](docs/research/M1/rule-peer-denial-conformance-2026-10-14.md)
records all 192 denials, unchanged listener/journal/socket and owned identity/
descriptor cleanup, pinned public views, native resumption and every retained
worker/read/source/preservation/teardown gate. Both failed candidates are retained;
prepared process overlap supplies no sustained-load or full M1 qualification.

[Grouped rule admission failures](docs/testing/M1-rule-admission-failures.md)
extend `make native-rules` with authorized malformed/ancillary/stalled requests,
retained failed-marker archives, exact public stale facts and native recovery.
The [native receipt](docs/research/M1/rule-admission-failure-conformance-2026-10-14.md)
records the exact tested candidates, failed attempt and scoped pass. Full M1
acceptance remains separate.

[Active fixed-worker dispatch interruption](docs/testing/M1-active-rule-dispatch.md)
adds a witnessed owned listener kill while the real supervisor and controlled
stalled leaf hold read-only PF handles, retained public facts/interlocks and
explicit native recovery. Normal collector/ioctl and full M1 remain separate.
The [native receipt](docs/research/M1/active-rule-dispatch-conformance-2026-10-14.md)
records the executed candidate, first failed attempt, 151 component groups and
all read/rule/worker, source, preservation and teardown gates.

[Active worker forwarding qualification](docs/testing/M1-active-rule-forwarding.md)
adds `make native-forwarding-active`: the witnessed controlled worker/listener
fault, natural cleanup and intact archival recovery while separate peers exercise
both established and fresh IPv4/IPv6 flows. Native evidence is recorded separately.
The [native receipt](docs/research/M1/active-rule-forwarding-conformance-2026-10-14.md)
records both attempts, 151 component groups, all traffic/preservation/cleanup gates
and 262 selected source blobs at the exact executed candidates. Full M1 stays open.

[Independent named service-check consumers](docs/testing/M1-named-service-consumers.md)
adds `make named-consumers` and the distinct `make native-named-checks` profile.
The checker groups actual unconfigured Core/API/CLI/Console and all 18 synthetic
contract scenarios, preserving exact times, uncertainty and failure boundaries.
Native daemon composition, browser execution and full M1 remain separate.

The [named consumer receipt](docs/research/M1/named-consumer-conformance-2026-10-15.md)
records the exact three-repository candidates, 165 native component groups,
eight consumer stages, retained failed attempt and remaining qualification limits.

[Actual ntpd consumer composition](docs/testing/M1-ntpd-consumer-composition.md)
groups the production native reader, shared Core API/CLI, Console full/fragment,
owned helper timeout/kill/interlock/recovery and Core empty-cache/expiry cases in
`make native-ntpd-consumers`. Native execution needs its candidate receipt; this
does not close browser, forwarding, resources, other service predicates or M1.
The [native receipt](docs/research/M1/ntpd-consumer-composition-2026-10-15.md)
records the real unsynchronized report, grouped recovery pass, exact source
candidates and retained unqualified first attempt.

[Ntpd admission and finite pressure](docs/testing/M1-ntpd-admission-pressure.md)
extends the native consumer profile with fixed wrong-caller/malformed/slow/
actually-sent-rights requests, endpoint interlocks/recovery and a joined mixed
management cohort. The [native receipt](docs/research/M1/ntpd-admission-conformance-2026-10-15.md)
records 174 component groups and all fourteen admission/consumer groups at the
signed candidate, including actual ancillary dispositions and mixed refresh
outcomes. Broad stress and full M1 stay open.

[Ntpd failure and forwarding](docs/testing/M1-ntpd-forwarding-recovery.md)
adds `make native-forwarding-ntpd`: the full admission/consumer composition with
fixed pause/kill/recovery traffic checkpoints, established and fresh IPv4/IPv6
flows, exact PF version continuity and native preservation. Native qualification
requires its executed candidate receipt; full M1 remains open.

The [ntpd forwarding receipt](docs/research/M1/ntpd-forwarding-conformance-2026-10-16.md)
records the exact three-repository candidates, complete fourteen-group composition,
both 1800-echo streams and all fresh outage/recovery flows with native preservation.
The interrupted bring-up remains unqualified; broad M1 acceptance stays open.

The opt-in [resource pilot](docs/testing/M1-resource-pilot.md) groups warm RSS,
five-minute idle process CPU and ten-reader cached full/fragment page measurements
on the owned QEMU smoke fixture through `make native-resources`. The
[native receipt](docs/research/M1/resource-pilot-conformance-2026-10-18.md)
records the scoped pass and above-goal VM idle CPU result. Declared small/stress
and hardware qualification remain open.

The same [resource pilot design](docs/testing/M1-resource-pilot.md) now includes
a grouped native reaped-child calibration and separately reported child CPU.
The [separate native receipt](docs/research/M1/reaped-child-resource-pilot-conformance-2026-10-18.md)
records the scoped pass and above-goal process-plus-reaped-child accounting ratio.
The historical process-only receipt retains its candidates; exact interval-boundary
accounting and the broader resource gate remain open.

## Development method

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and [contribution guide](CONTRIBUTING.md).
The existing GitHub workflow owns live work; product/platform requirements,
verification and operational authority remain local to Arxwall Conformance.
