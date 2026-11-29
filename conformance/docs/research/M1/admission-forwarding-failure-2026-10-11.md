# Interrupted real rule admission/forwarding evidence

Date: 2026-10-11. Scope: [issue #45](https://github.com/gonz0w/arxwall-conformance/issues/45),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-002/003/004/005/008/009; FAIL-01, PRIV-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01; RL-07/08/09. [Test design](../../testing/M1-admission-forwarding-failure.md).
Machine-readable [sanitized receipt](admission-forwarding-failure-2026-10-11.json).

## Result and candidates

The scoped real held-admission listener SIGKILL and explicit recovery test passed on three
isolated OpenBSD 7.9 AMD64 guests. Core stayed the same unprivileged process,
credential and observation context. Complete rule observations retained honest
stale native-error facts through listener loss and recovered against independent
native readings. Both families completed established and fresh traffic; all 21
preservation comparisons, independent main-ruleset version continuity and owned
cleanup passed.

| Repository | Executed signed revision | Selected inputs |
|---|---|---:|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | 139 |
| Conformance | `209fd6c6fcb4549e4758545830faa131830d875d` | 57 |

Every selected source blob matched its clean committed candidate before execution
and remained identical afterward. The receipt records all source SHA-256 values,
actual fixture controller/Core/CLI/static Go worker/C listener/entry/peer hashes,
compiled production listener/entry hashes, native tools/headers, kernel/toolchain
pins and CGo build identity. Evidence-only follow-up commits preserve these
executed source bytes. Historical fault receipts remain candidate-bound; this
result does not close parent #16 or full M1.

## Native boundaries and lifecycle

Pinned Go 1.27.1 built actual CGo Core with the reviewed `arxrulefixture` literal
socket path and CLI, running at UID/GID 65534 with empty supplementary groups.
The actual fixed pledged root listener dispatches the static base-C admission
entry and static Go/CGo worker. The entry validates authority, opens PF read-only,
enters the reviewed jail and permanently drops to separate UID/GID 32765. The
independent standard-library controller executes natively from freshly selected,
hash-verified Conformance source. The owned unprivileged probe connects without sending request bytes/rights.
Root handles only fixture lifecycle and fixed independent native oracle/inventory
reads; no discovered entry/worker PID is signalled. Production-path C images and broader
shared bootstrap component suites were compiled only; they were not executed or
installed by this profile. Existing component security qualification is separate.

Host/QEMU: Darwin arm64, QEMU emulator version 11.1.1.
Gateway: four virtual CPUs, 4096 MiB; each peer: two CPUs, 1024 MiB.
Immutable base SHA-256: `84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`. Owned private UNIX data links and
restricted private management have no host mounts/bridges/taps/external data
network. Verified permanent ARP and ULA/link-local NDP preceded routes. Only
read-only neighbour checks followed pre-baseline negative controls.

| Stage | Completed assertions |
|---|---|
| Ready | Exclusive private Core bootstrap; fixed pledged listener and actual native worker; authenticated complete pinned rule API/CLI pages and native inventory/context parity; independent numbered rule brackets; empty/invalid credential denials |
| Killed | Actual held root admission entry and marked journal observed before kill; descriptors 0–3 only with accepted socket, no PF/worker; only owned listener SIGKILL/reaped; known reparented entry observed alive through socket descriptors; native EOF without facts 2.5–5.5 seconds after connection and probe clean exit/reap; entry disappears naturally/no survivors, marker retained; same Core/native inventory/credential/context and honest complete stale native-error rule facts/times; prior pinned API/CLI selection unchanged |
| Recovered | Existing endpoint refuses startup; exact dead socket/retained marker/no survivors rechecked; only socket removed and startup still refuses marked journal without recreating endpoint; explicit root fixture exclusively locks/validates the same existing single-link root-only inode, checks exact known marker and no survivors twice, truncates/fsyncs, then restarts same listener/entry/worker; complete native rule brackets recover without Core restart; stale selected API/CLI generation unchanged |
| Stopped | Same Core/native/parity rechecked; Core and listener clean exits/reaps; empty marker/no dispatch/worker survivors; listeners released, private socket/Core state removed; bounded controller exits zero without diagnostics or trailing output |

The independent oracle uses numbered pfctl label reads for main rules 4–7:
`fixture-v4`, `fixture-v6`, `fixture-out-v4`, `fixture-out-v6`. Public pages contain
all four labelled rows and eight scanned rules. All six exact counters fit their
monotonic inclusive before/after brackets. Up to four ordinary churn attempts
are allowed; lifecycle, authority, interlock, preservation and forwarding failures
are never retried into success. Missing/zero/fresh facts and replacement successful
timestamps cannot stand in for retained stale facts.

This kills the listener **during real admission, before PF opens or a worker
launches**. The owned client writes no bytes/rights. Independent native process
and descriptor checks prove the actual entry alive before/after listener death;
its three-second admission deadline is bracketed by the probe's 2.5–5.5 second
zero-byte EOF bound. It disappears naturally; no signal targets its discovered
PID. Unknown/extra entry lineage, worker survivors, unexpected capabilities,
early EOF, late cleanup or facts refuse qualification/recovery.

Startup refuses the known marked journal even after the dead socket is removed.
The explicit disposable root fixture alone performs reconciliation: no-follow
open of the existing inode, exclusive nonblocking flock, root:root regular
single-link mode 0600/size one, same device/inode, exact `!` byte read, repeated
absence-of-survivor checks, truncate and fsync before restart. It never creates or
replaces state or clears corrupt/unknown bytes. The idle profile keeps its no-reset
policy. No product reset endpoint or automatic recovery is introduced. Active
worker/collector interruption and installed-service recovery remain separate.

## Forwarding and preservation

Before baseline, real destination deny-port listeners answered locally while PF
blocked source traffic; disabling each forwarding family stopped fresh traffic
while private management remained available, then restoration recovered echoes.
Independent main-ruleset repeated reads stayed stable; reloading identical rules
changed the observed version before baseline. No PF reload occurred in the fault
window. Both original streams acknowledged their first exact echoes before all
baseline snapshots; outage bursts finished before socket reconciliation/restart,
and every outage/recovery burst overlapped both streams.

| Flow | Connections | Exact echoes | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Original IPv4 | 1 | 1800 | 198013 | 11 |
| Original IPv6 | 1 | 1800 | 198005 | 5 |
| Marked outage IPv4 | 32 | 32 | 1924 | 2 |
| Marked outage IPv6 | 32 | 32 | 1920 | 2 |
| Recovered IPv4 | 32 | 32 | 1918 | 2 |
| Recovered IPv6 | 32 | 32 | 1923 | 2 |

Each original connection completed all 1800 exact echoes within the required
180–240 second window, with three-second connect/echo bounds. These emulated
functional timings do not measure appliance throughput or hardware budgets.

All seven preservation fields passed on every guest: configuration file hashes,
PF rules, forwarding settings, full route topology, started base services,
owned fixture PF file and PF checksum. Only mutable route Ref/Use counters are
excluded; addresses/gateways/flags/MTU/priority/interfaces/order remain checked.
The independently observed gateway main-ruleset version stayed unchanged. No
configuration/route/neighbour/service/PF mutation occurred in the measured window.
Journal/socket changes are explicit private helper lifecycle state.
Owned peer shutdown, all three guest process groups disposed, private listeners
closed, immutable base unchanged and selected source bytes unchanged all passed.
Raw credentials, native inventory, PIDs, socket/host paths and SSH diagnostics
remain private; public native artifact paths identify only synthetic guest files.

## Attempts, checks and remaining work

- `209fd6c6fcb4549e4758545830faa131830d875d` passed every scoped native gate.

`make check lint test secrets go-check go-race go-fuzz` passed: 53 Python tests,
normal/pure-Go behavioral tests, vet/race, five bounded public/parser fuzz targets,
pinned builds and OpenBSD cross-builds. Regression checks reject changed counters
on either retained row, successful timestamp substitution, incomplete pages,
missing/fabricated facts, survivor/unknown lineage, PF/outside descriptor handles, unsafe interlock
metadata, non-exact/partial probe acknowledgements, substituted fault scopes,
omitted stages/assertions/family flows/preservation, lost stream overlap, private
receipt fields and fault markers without completed acknowledgements. Foundation
gates pass again for the evidence-only follow-up. Portable checks alone establish
no native support.

Active worker/collector failure, syscall kills, power/media/boot durability, installed packaging and
confinement, Console/browser accessibility, concurrent helper denial/resource
budgets, all PF anchors/tables/states, NAT/VPN, dynamic discovery, hardware
performance and full M1 remain open. No live lab host was modified, no product
service was installed/enabled and no appliance cutover is justified by this result.
