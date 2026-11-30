# Aggregate PF helper failure/forwarding evidence

Date: 2026-10-11. Scope: [issue #41](https://github.com/gonz0w/arxwall-conformance/issues/41),
child of [#16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Trace: M1-002/003/004/005/008/009; FAIL-01, PRIV-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01. Related: [test design](../../testing/M1-pf-forwarding-failure.md).
Machine-readable [sanitized receipt](pf-forwarding-failure-2026-10-11.json).

## Result and exact candidates

The scoped aggregate PF helper SIGKILL/recovery test passed on three isolated
OpenBSD 7.9 AMD64 guests. Core remained the same unprivileged process/credential/
observation context. PF observations retained honest stale native-error facts
through helper loss and recovered after explicit reconciliation/restart. Both
families completed established and fresh traffic, all 21 preservation comparisons,
independent main-ruleset version continuity and owned cleanup.

| Repository | Executed source revision | Selected inputs |
|---|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | 121 |
| Conformance | `71ee528024616ae268f3278e7f6ea5e25ea8c93f` | 50 |

Every selected source blob matched the clean committed candidate before native
execution and remained identical after it. The receipt records every source
SHA-256, actual controller/helper/launcher/Core/CLI/peer executable hash,
native tool/header hashes, kernel/toolchain pins and native CGo build information.
Evidence-only follow-up commits do not change this executed source selection.
Historical Core/Console kill receipts remain bound to their original candidates;
this test does not requalify those faults or close parent #16/full M1.

## Native execution and boundaries

Pinned Go 1.27.1 built actual CGo Core/CLI and the reviewed helper test entry in
the gateway guest. The independent standard-library-only controller was freshly
cross-built from selected Conformance source, hash-verified after staging and
executed natively. The unchanged fixed base-C launcher installed hard limits,
closed inherited descriptors and execed the helper entry. The helper bound as
root and permanently dropped to UID/GID 32766; its actual process identity and
root-bound unauthorized-caller response passed. Actual Core/CLI ran as UID/GID
32767 with empty supplementary groups and distinct helper authority.

This is a disposable test entry invoking the existing aggregate pf-status helper
implementation, not an installed product executable/service. Shared bootstrap
startup/lifecycle/management binaries were compiled, but their broader test suites
were not executed by this profile.

Host/QEMU: Darwin arm64, QEMU emulator version 11.1.1.
Gateway: four virtual CPUs, 4096 MiB; each peer: two virtual CPUs, 1024 MiB.
Immutable base SHA-256: `84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`. Two owned private UNIX data links,
per-guest restricted private management, no host mounts/bridges/taps/external data
network. Verified permanent static ARP and ULA/link-local NDP preceded routes;
only read-only verification followed pre-baseline negative controls. No neighbour
setter, PF reload, native configuration/route/service mutation ran in the window.

## Lifecycle and public observations

| Stage | Completed required assertions |
|---|---|
| Ready | Exclusive private Core bootstrap and reinitialization refusal; dropped helper worker/root bind; authenticated pinned native inventory/PF API/CLI parity; independent stable pfctl facts and unauthenticated/invalid-credential denials |
| Killed | Exact owned helper SIGKILL reaped; owned root socket retained with no listener; same Core/native inventory stays available; a new collection reports stale native-error PF values and exact last-good successful timestamps; pinned prior generation unchanged |
| Recovered | Same executable refuses retained endpoint; exact owned dead socket reverified and explicitly removed; helper/native PF facts recover against stable independent pfctl readings without Core restart; credential/context and stale selected generation unchanged |
| Stopped | Core/native continuity/parity rechecked; Core clean exit/reap and listener release; helper SIGTERM exit/reap and socket listener refusal; private socket/state removed, bounded controller exits zero with no diagnostics/suffix |

At most five bounded stable-before/after comparisons permit ordinary changing PF
state counts. Lifecycle, forwarding, authority, preservation and malformed-receipt
failures have no success retry. Old facts/timestamps cannot become zero/fresh on
failure. Root reconciliation removed only the fixture's exact owned dead socket
following confirmed process death and retained-endpoint restart refusal.

## Independent forwarding and preservation

Before the measured window, actual local deny-port listeners answered while PF
blocked their source connections; independently disabling each forwarding family
stopped new traffic while private management stayed available, then restored
echoes. PF main-ruleset repeated reads stayed stable and an identical-rules reload
changed the independently observed active version before baseline. No reload
occurred during the measured helper fault/recovery window.

Both original streams acknowledged actual first echoes before all baseline
snapshots. Every outage/recovery burst overlapped both continuing streams. Outage
bursts completed before socket reconciliation/helper restart.

| Flow | Connections | Exact echoes | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Original IPv4 | 1 | 1800 | 198003 | 5 |
| Original IPv6 | 1 | 1800 | 197997 | 7 |
| Helper outage IPv4 | 32 | 32 | 1921 | 3 |
| Helper outage IPv6 | 32 | 32 | 1918 | 3 |
| Recovered IPv4 | 32 | 32 | 1927 | 3 |
| Recovered IPv6 | 32 | 32 | 1933 | 3 |

The extended profile requires exactly 1800 echoes on one original connection and
a 180–240 second stream window, with unchanged three-second connect/echo limits.
These emulated timings qualify only the bounded functional fixture; they do not
measure appliance throughput or meet M1 hardware performance budgets.

All seven preservation fields passed on every guest: configuration file hashes,
PF rules, forwarding settings, full route topology, started base services,
owned fixture PF file and PF checksum. Route comparison excludes only mutable
Ref/Use counters and retains addresses/gateways/flags/MTU/priority/interfaces/order.
Independent gateway main-ruleset version stayed unchanged. No all-anchor/table/
state-content, dynamic-neighbour or hardware interpretation is implied.

Owned peer shutdown, all three guest process groups disposed, private listeners
closed, immutable base hash unchanged and selected source bytes unchanged all
passed. Private credentials, socket/host paths, PIDs, native inventory and SSH
diagnostics are absent from the public receipt.

## Attempts, checks and remaining acceptance

- `71ee528024616ae268f3278e7f6ea5e25ea8c93f` passed every declared scoped native gate.

`make check lint test secrets go-check go-race go-fuzz` passed: 45 Python tests,
normal/pure-Go behavioral tests, Go vet/race, five bounded public/parser fuzz
targets, pinned builds and OpenBSD cross-builds. Behavioral regressions reject
fresh/fabricated/changed-timestamp PF retention, substituted helper scope, skipped
stages/assertions, missing family flows, lost stream overlap, incomplete or changed
preservation, malformed/private-field receipts and unacknowledged fault markers.
Portable/cross-build checks alone establish no native claim.

Rule-listener/worker failure and recovery, kills inside collector syscalls,
installed service packaging/confinement, Console HTML/real-browser accessibility,
concurrent helper denial/resource budgets, all PF anchors/tables/states, NAT/VPN,
dynamic discovery, hardware performance and full M1 remain open. No live lab
system was modified, no product service installed/enabled and no appliance cutover
is justified by this scoped result.
