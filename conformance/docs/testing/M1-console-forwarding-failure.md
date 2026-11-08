# Console failure during native forwarding

Scope: [issue #39](https://github.com/gonz0w/arxwall-conformance/issues/39),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-003/004/005/008/009; AUTH-01, CONTRACT-01, NOCHANGE-01, RESTART-01,
BUILD-01. Related: [peer fixture](M1-forwarding-peer-fixture.md),
[Core failure design](M1-core-forwarding-failure.md),
[M1 Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/TDD.md),
[Console startup](https://github.com/gonz0w/arxwall-console/blob/main/docs/engineering/console-startup.md).

Run `make go-check native-forwarding-console` from clean committed Core, Console
and Conformance sibling candidates. The same three owned disposable OpenBSD 7.9
AMD64 guests provide private data links and separate management. Core and CLI are
built with pinned guest Go and CGo. Console and the independent controller are
freshly cross-built with pinned Go from selected committed source, staged with
hash verification and executed natively as nobody. No product helper/service is
installed or enabled; no live lab system is touched. All three source closures,
revisions, binary/tool hashes and preservation receipts are mandatory evidence.

| Stage | Required observable behavior |
|---|---|
| Preparation | Exclusive private Core/Console initialization with distinct credentials; authenticated native API/CLI facts and independent kernel interface oracle; actual Console login/session plus exact selected HTML; unauthenticated Console access denied |
| Baseline | Existing PF-version read/reload, live-listener deny and forwarding-off/recovery controls pass; both original streams acknowledge actual echoes and remain active across all baseline snapshots |
| Outage | Kill only actual owned Console, reap an explicitly SIGKILL exit, rebind/release its listener and prove browser connection unavailable; actual same Core process, credential and observation context continue serving native API/CLI |
| Outage traffic | Each family opens 32 fresh exact-echo connections before restart while both established streams continue |
| Recovery | Restart same Console binary/listener/credential against existing Core; retained old cookie is denied, fresh login issues a distinct session, selected native HTML recovers and explicit old-cookie replay is still denied; Core context/credential/process remain unchanged |
| Recovery traffic | Another 32 fresh connections per family overlap both continuing streams; original single connections each complete all 1800 exact echoes |
| Cleanup | Recheck native Core continuity, gracefully stop/reap Console and Core and prove listener release; remove private state and bound controller exit/output; all 21 snapshots and independent main-ruleset version unchanged; peer/VM/listener/image/source cleanup passes |

A control acknowledgment names only its completed assertions, on its existing
bounded SSH channel. No extra readiness handshake or retry occurs. The failure
execution marker becomes true only after a validated kill acknowledgment; boot
or preparation failure does not masquerade as an executed product failure.
Schema 4 names only Console SIGKILL/restart/session invalidation. Its separately
selected `long4`/`long6` operations require exactly 1800 echoes on one connection
and a 180–240 second native window. The owned `serve-long` server has a fixed
600-second alarm, host stream channels a 270-second deadline and the independent
Console controller a six-minute deadline. Per-connect/per-echo three-second
limits and readiness/overlap gates are unchanged. Ordinary peer/Core profiles
still require 600 echoes and their original deadlines; a short receipt cannot
qualify this extended Console profile. Missing,
malformed, reordered or Core-substituted assertions, incomplete family flows,
expired stream overlap, missing session denial or preservation refuse acceptance.
Core's API context prefix must stay unchanged; its ordinary collection sequence
may advance. Console restart clears sessions, while Core restart is a separately
qualified historical candidate, not exercised by this test.

Fixed owned IPv6 neighbours include both ULA and scoped EUI-64 link-local
addresses. Permanent entries are verified before adding the opposite-subnet
routes that reference those gateways. No referenced neighbour is deleted and no
cache flush, ignored failure or retry occurs. Actual permanent-cache receipts
are checked read-only again after
the forwarding-off controls and before baseline acquisition; already installed
entries are never blindly added again. No neighbour setter
runs inside the measured window; the full route comparator still ignores only
mutable Ref/Use counters. Failed before/after route bytes are retained privately
for diagnosis, rather than substituting a later network dump. OpenBSD's
[`ndp(8)`](https://man.openbsd.org/OpenBSD-7.9/ndp.8) documents permanent
entries when `temp` is omitted; this fixture explicitly verifies that property.

The shared fixture/control infrastructure is reused; the original Core-specific
schema and checks stay distinct. Regression gates retain rejection behavior for
Core receipts. Its previously merged evidence remains bound to its exact original
source hashes; this Console run cannot qualify a new Core-kill candidate.

Raw credentials, cookies, native inventories, host paths and SSH diagnostics stay
in ignored `.tools/native-forwarding-console-report.json` or the corresponding
failure receipt. Publish only reviewed assertions, counters, timings, exact
revisions, SHA-256 hashes and scope. Emulated/static-neighbour TCP testing does not
qualify NAT, VPN, dynamic discovery, hardware throughput, all PF anchors/tables,
installed service confinement, a kill inside a collector syscall, real-browser
keyboard/no-JS/accessibility behavior, helper failure or full M1 acceptance.
