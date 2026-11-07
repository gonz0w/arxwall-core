# Idle rule-listener failure during forwarding

Scope: [issue #43](https://github.com/gonz0w/arxwall-conformance/issues/43),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-002/003/004/005/008/009; FAIL-01, PRIV-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01. Related: [peer fixture](M1-forwarding-peer-fixture.md),
[rule composition](M1-rule-composition.md),
[listener decision](https://github.com/gonz0w/arxwall-core/blob/main/docs/adr/0019-fixed-rule-listener-dispatch.md),
[rule observations decision](https://github.com/gonz0w/arxwall-core/blob/main/docs/adr/0020-pf-rule-observations.md),
[M1 Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/TDD.md).

Run `make native-forwarding-rules` from clean committed Core/Conformance siblings.
The existing three owned disposable OpenBSD 7.9 AMD64 guests retain separate
source/destination data links and private management. Pinned guest Go builds
actual CGo Core with the reviewed `arxrulefixture` literal socket path and CLI.
Core/CLI run as UID/GID 65534 with empty supplementary groups. The fixed pledged
root listener dispatches the actual static base-C admission/entry and static
Go/CGo worker. The entry validates the caller, binds PF read-only, enters the
fixed jail and drops permanently to separate UID/GID 32765. Root controller
imports only public contracts and the standard library. Synthetic private
fixture ownership setup occurs before baseline; no installed service changes.

| Stage | Mandatory assertions |
|---|---|
| Ready | Exclusive private Core bootstrap; actual fixed pledged root listener and native worker; pinned complete rule API/CLI page brackets independent numbered pfctl label reads; native inventory/context parity and authentication denials |
| Baseline | Existing real-listener PF denial, forwarding-off/recovery and main-ruleset version contrasts; both original dual-stack streams acknowledge first echoes before measurement |
| Killed | Completed collection and empty dispatch marker/no dispatch or worker survivors; SIGKILL/reap only the owned idle listener; retained root-owned endpoint refuses connections, marker still empty and no survivors; same Core/context/credential/native inventory; new generation honestly reports stale native-error rules, retaining complete rows, scope, scanned count and successful fact times; prior pinned API/CLI selection unchanged |
| Outage flows | 32 fresh exact-echo connections per family before socket reconciliation/restart, overlapping both original streams |
| Recovered | Same listener refuses existing endpoint; verify owned dead socket, empty marker and no survivors again, remove only socket, explicitly restart same listener/entry/worker; independent native rule brackets recover without Core restart; selected stale API/CLI facts remain unchanged |
| Recovery flows | 32 further fresh connections per family overlap both streams; each original single connection completes 1800 exact echoes |
| Stopped | Same Core/native/parity rechecked; clean Core and idle listener exits, empty marker/no survivors, endpoint released and private socket/Core state removed; all 21 preservation rows and independent main-ruleset version unchanged; owned peers/VM/listeners/image/source cleanup passes |

The oracle reads numbered rules 4–7 independently through fixed pfctl arguments:
`fixture-v4`, `fixture-v6`, `fixture-out-v4`, `fixture-out-v6`. Complete public
pages must report eight scanned main rules, four labelled rows, exact six-counter
integer strings, ordinal/label identity and monotonic inclusive before/after
brackets. At most four attempts handle ordinary counter churn. No lifecycle,
authority, forwarding, interlock or malformed receipt failure is retried.
Unlabelled rules, anchors, tables and states are not claimed as observed.

Schema 6 requires the exact idle-listener scope, four assertion receipts and event
order, actual image/controller hashes, CGo fixture build identity, validated static
ELF profiles, both candidate revisions/closures, all family flows and preservation
rows. The kill execution marker follows only a valid completed kill acknowledgement.
Both original streams require 1800 echoes on one connection, a 180–240 second
window and three-second connection/echo limits; controller is bounded to six
minutes. PF/configuration/route/neighbour/service state does not change inside
the measured window.

This deliberately kills **between completed dispatches**. Nonempty/corrupt
dispatch state, a remaining dispatch/worker, unknown process inventory or socket
ownership refuses qualification and recovery. There is no marker reset path and
no automatic product recovery. SIGKILL during dispatch or worker failure needs
separate recovery design/evidence and remains open under #16.

The source closure includes every compiled Go/C/H input, transitive Python driver
imports, test sources, build scripts and fixed toolchain/VM artifacts. Fixture and
production C listener/entry images compile with the same warning/ELF gates; only
fixture paths execute. Production-path images and shared bootstrap component test
binaries are compiled only. This profile does not requalify every component
security gate, installed confinement, Console/browser behavior, NAT/VPN, hardware
performance or full M1 acceptance.

Raw credentials, PIDs, native inventory, socket/host paths and SSH diagnostics stay
ignored in `.tools/`. Public evidence contains reviewed booleans, counts/timings,
assertions and source/executable/tool SHA-256 hashes. Native failures retain private
candidate-bound receipts; failed attempts are disclosed before a replacement run.
