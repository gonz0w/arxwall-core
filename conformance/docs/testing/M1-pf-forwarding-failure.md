# Aggregate PF helper failure during forwarding

Scope: [issue #41](https://github.com/gonz0w/arxwall-conformance/issues/41),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-002/003/004/005/008/009; FAIL-01, PRIV-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01. Related: [peer fixture](M1-forwarding-peer-fixture.md),
[PF composition](M1-pf-composition.md),
[Core aggregate PF decision](https://github.com/gonz0w/arxwall-core/blob/main/docs/adr/0010-pf-cache-management.md),
[M1 Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/TDD.md).

Run `make native-forwarding-pf` from clean committed Core/Conformance siblings.
The existing three owned disposable OpenBSD 7.9 AMD64 guests have independent
source/destination data links and separate private management. Pinned guest Go
builds actual CGo Core, CLI and the reviewed aggregate helper test entry. The
unchanged base-C launcher sets hard limits, closes inherited descriptors and
executes that fixed entry, which binds as root and permanently drops to separate
UID/GID 32766. Core/CLI run as UID/GID 32767 with no supplementary groups.
The independent root-owned controller imports only the standard library and
public contracts. Root handles fixture ownership/lifecycle and fixed independent
PF/worker-identity reads. No installed helper/service or live lab host is changed.

| Stage | Mandatory assertions |
|---|---|
| Ready | Exclusive private Core bootstrap, root-bind unauthorized-caller response and actual dropped-worker identity; pinned API/CLI native inventory and PF facts agree with independent stable before/after pfctl readings; unauthenticated/invalid credentials denied |
| Baseline | Existing live-listener PF denial, forwarding-off/recovery and main-ruleset read/reload contrasts pass; both original dual-stack streams acknowledge actual first echoes and survive baseline acquisition |
| Killed | Kill/reap only the owned actual helper with SIGKILL; exact root-owned 0660 endpoint remains but connection is refused; same Core process/credential/context and native inventory continue; a new generation shows stale native-error PF facts with unchanged last-good values/timestamps and pinned API/CLI parity; selected prior generation unchanged |
| Outage flows | Each family opens 32 fresh exact-echo connections before any socket reconciliation/restart, while both original streams remain active |
| Recovered | Same helper executable refuses existing endpoint; verify the exact owned dead socket again, remove only it and explicitly restart; native PF facts recover against independent stable pfctl readings without Core restart; stale selected generation remains unchanged |
| Recovery flows | Another 32 fresh connections per family overlap both established streams; each original single connection completes all 1800 exact echoes |
| Stopped | Recheck Core/native/parity, gracefully stop/reap Core, reap helper SIGTERM, prove both listeners released and remove owned private socket/state; all 21 preservation comparisons and independent main-ruleset version unchanged, then owned peer/VM/listener/image/source cleanup passes |

Schema 5 covers only aggregate pf-status helper SIGKILL and explicit socket
reconciliation/restart. All fixed assertions, event order, actual executable
hashes, both source revisions/closures, family flows and preservation rows are
required. A kill execution marker follows only a validated completed kill stage;
failed preparation/acknowledgement cannot qualify the experiment. The existing
extended profile retains exactly 1800 echoes, one connection, a 180–240 second
stream window, three-second connect/echo limits and a six-minute controller bound.
Original 600-echo peer/Core qualification remains distinct and candidate-bound.

Independent native PF oracle comparisons allow at most five attempts to bracket
ordinary changing state counts. They never retry failed lifecycle, forwarding,
preservation, malformed receipt or authority assertions. Public retained facts
include exact integer strings and successful timestamps; missing/zero/fresh or a
new timestamp cannot substitute for stale failure. No PF/configuration/route/
neighbour/service mutation occurs inside the measured window. Root-owned private
socket reconciliation changes only this fixture endpoint after helper death.

Raw credentials, native inventory, PIDs, socket paths and SSH diagnostics remain
ignored in `.tools/`. Public evidence contains reviewed booleans, counts/timings,
assertions and SHA-256 source/executable/tool hashes. This does not qualify rule
listener/worker failure, a kill inside a collector syscall, installed confinement,
Console/browser UI, all PF anchors/tables/states, NAT, VPN, dynamic discovery,
hardware performance or full M1 acceptance. Startup component binaries compiled
by the shared bootstrap are not executed/qualified by this forwarding profile.
