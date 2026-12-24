# Core failure during native forwarding

Scope: [issue #37](https://github.com/gonz0w/arxwall-conformance/issues/37),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Requirement trace: M1-003/004/008/009; NOCHANGE-01, RESTART-01, BUILD-01.
Related: [peer fixture](M1-forwarding-peer-fixture.md),
[M1 Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/TDD.md),
[startup Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/startup-TDD.md).

Run `make go-check native-forwarding-core` with clean committed Conformance and
Core sibling candidates. The fixture uses the pinned three disposable OpenBSD
7.9 AMD64 guests and owned private data links. It never uses a live appliance,
host bridge/tap or mounted host filesystem. No installed product service or
privileged product helper is enabled. Core and CLI are compiled with the pinned
guest Go toolchain and CGo; the independent controller is cross-built with pinned
Go and executes as nobody on the gateway. Source selections, binary hashes and
native build info bind the receipt to its candidates.

The controller bootstraps private credentials exclusively and starts the actual
unprivileged foreground Core. It verifies authenticated native API and CLI facts,
an independent interface-name/index oracle and missing/wrong-auth denials.
Assertion acknowledgments use the existing SSH channel, with bounded strict JSON;
credentials and observations stay private. No extra readiness SSH polling occurs.

| Stage | Required behavior |
|---|---|
| Preparation | Existing live-listener PF deny and per-family forwarding-off/recovery controls pass; read-only main-ruleset version reads remain stable and identical-rules reload changes it |
| Baseline | Both established streams acknowledge a real echo; all three guest snapshots and main-ruleset generation are acquired while both streams continue |
| Core outage | SIGKILL only the owned actual Core; reap an exit explicitly caused by SIGKILL, rebind/release its listener, and verify API/CLI unavailable |
| Outage traffic | 32 fresh exact-echo connections for each family complete before restart, while both established streams remain active |
| Recovery | Explicitly start the same Core binary/listener/credential; native API/CLI observations recover and both reject the old generation as expired |
| Recovery traffic | Another 32 fresh connections per family overlap both continuing streams; each original connection completes all 600 exact exchanges |
| Cleanup/preservation | Graceful Core exit, released listener, private state removal, controller exit without extra output; all 21 independent snapshots and PF main-ruleset version unchanged; peer server/VMs/listeners disposed and immutable image/source inputs unchanged |

After both first echoes, the controller reads the gateway baseline while the
two free pool workers read the source and destination baselines. It joins all
started reads before handling failure or measuring the PF generation. This keeps
three independent guest reads inside the original 600-exchange window. Each guest
still uses one bounded snapshot command. Traffic launches remain serialized.

Every stage is mandatory. Receipt schema 3 names only
`core-sigkill-explicit-restart`; it cannot stand in for Console/helper failures or
full M1 acceptance. The original schema-2 fixture stays available unchanged in
scope. Malformed/missing/reordered control assertions, incomplete traffic, expired
stream overlap, CGo-disabled build evidence and missing preservation rows refuse
qualification. No automatic retry turns a failed run into passing evidence.

The enabled service snapshot observes base `rcctl` service state; the foreground
Core process intentionally changes across failure/recovery and has its own owned
lifecycle assertions. Static ARP/NDP, isolated TCP and emulated timing retain the
peer fixture limits. NAT, VPN, dynamic neighbour discovery, browser/session and
helper failures, failure exactly inside a collector syscall, hardware throughput,
service installation and appliance qualification remain separate work.

Private reports are `.tools/native-forwarding-core-report.json` or
`.tools/native-forwarding-core-failure.json`. Promote only reviewed assertion
names, counters, timings, SHA-256 hashes, scoped topology and exact revisions;
never raw credentials, private process/address/path details or diagnostics.

[2026-10-11 native evidence](../research/M1/core-forwarding-failure-2026-10-11.md)
records the scoped Core failure/recovery pass and exact executable candidates.
