# Native Core failure and forwarding evidence

Date: 2026-10-11. Result: **scoped pass** for
[issue #37](https://github.com/gonz0w/arxwall-conformance/issues/37).
[Sanitized receipt](core-forwarding-failure-2026-10-11.json) and
[test design](../../testing/M1-core-forwarding-failure.md).
Trace: M1-003/004/008/009; NOCHANGE-01, RESTART-01, BUILD-01.

Actual unprivileged CGo Core was killed with SIGKILL and explicitly restarted
while two independently verified TCP connections continued through the isolated
gateway. New IPv4/IPv6 connections succeeded during the confirmed outage and
again after recovery. Native API/CLI facts recovered on the same listener and
credential; both consumers refused the old generation with `generation_expired`.
All required preservation and cleanup assertions passed.

## Candidates and native environment

- Core: `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242`.
- Conformance executable/fixture candidate:
  `2308325d6538b9b1fc337a8a3e9eeeb1b7d33bcc`.
- Clean trees and selected committed blob hashes matched before execution; every
  selected source input remained identical after teardown. Selected inputs and
  native binary/tool/header hashes are retained in the receipt.
- Three disposable OpenBSD 7.9 AMD64 snapshot guests; gateway 4 CPU/4096 MiB,
  source/destination 2 CPU/1024 MiB each; QEMU 11.1.1 on Darwin arm64.
- Core and CLI built in the gateway with pinned Go 1.27.1 and CGo enabled.
  The independent controller was freshly cross-built from selected Conformance
  source with pinned host Go and executed natively as nobody. It imports no
  product packages. Native build info and compiled binary hashes are recorded.
- Bootstrap also compiled Core lifecycle/test binaries; this run did **not**
  execute their suites. Their compilation is not a native test result.
- Two private UNIX stream data links, separate restricted per-guest loopback SSH
  management, static ARP/NDP; no host bridge/tap, host mounts or external test
  network. No product service or helper was installed/enabled.

## Actual management behavior

The strict four-stage controller receipt proves exclusive credential bootstrap,
authenticated native API/CLI observations, the independent kernel interface-name
and index oracle, and missing/wrong authentication refusal. It then kills only
the actual owned Core, waits for an exit specifically caused by SIGKILL, proves
the listener can be rebound/released, and verifies API/CLI unavailable.

Both outage bursts complete before any restart command. The controller then
starts the same binary on the same listener with unchanged private credentials,
verifies native observations through both consumers and refuses the previous
generation through API and CLI. After all traffic completes, SIGTERM yields a
clean owned Core exit, released listener and removal of private state. The owned
controller exits zero with no diagnostics or extra receipt bytes. Assertion
acknowledgments use its existing channel; no extra SSH readiness polling or
automatic retry occurs.

## Independent traffic and preservation

| Traffic | Connections | Exact echo exchanges | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Established IPv4 | 1 | 600 | 66003 | 3 |
| Established IPv6 | 1 | 600 | 66005 | 4 |
| Fresh IPv4 during confirmed Core outage | 32 | 32 | 1918 | 2 |
| Fresh IPv6 during confirmed Core outage | 32 | 32 | 1916 | 2 |
| Fresh IPv4 after explicit Core recovery | 32 | 32 | 1920 | 2 |
| Fresh IPv6 after explicit Core recovery | 32 | 32 | 1920 | 2 |

Each fresh burst overlaps both continuing established streams. Before the window,
both live destination deny-port listeners answer locally but gateway PF blocks
the corresponding connections. Disabling each forwarding family independently
blocks its allowed connection while management remains reachable; restoration
recovers its exact echo. All ten pre-baseline controls and six window receipts
pass; connection errors remain expected negative-control results, never zero
facts or invented successful traffic.

The independent read-only PF observer again proves repeated reads stable at
version 3. Reloading identical fixture rules before baseline changes the observed
main-ruleset version to 4 while rule text/checksum remain equal. Version 4 remains
identical across Core failure, recovery, traffic and cleanup. All 21 comparisons
across configuration hashes, PF rule text/checksum, forwarding settings, route
topology, base enabled-service lists and fixture policy pass. Only volatile route
reference/use counts are excluded from topology equality, as in the existing
fixture; raw snapshot hashes remain recorded.

All fifteen original fixture flags plus the owned Core/controller cleanup gate
pass. The destination server, all three VMs and all management listeners are
stopped; bootstrap keys are rejected, the immutable base hash remains identical
and selected source bytes remain unchanged. Raw credentials, inventories,
process IDs, host-private paths and SSH diagnostics stay in ignored private
reports.

## Attempts, local validation and limits

This slice's first native execution at `2308325d6538b9b1fc337a8a3e9eeeb1b7d33bcc`
passed all declared gates; no failed native attempt was discarded or retried.
Earlier fixture failures remain in the separate
[PF version evidence](pf-version-forwarding-2026-10-11.md) and
[original peer evidence](forwarding-fixture-2026-10-11.md), with their original
candidate/scope limits unchanged.

`make check lint test secrets go-check`, 34 Python tests, normal/pure-Go Go
contract tests, vet, required OpenBSD cross-builds, Go race checks and all five
existing public-contract fuzz targets passed. Regression checks refuse missing,
malformed or reordered control assertions, skipped outage/recovery, incomplete
family traffic, lost stream overlap, CGo-disabled Core build evidence and absent
or changed preservation rows. This evidence-only follow-up does not change any
selected executable input; native qualification remains bound to the candidate
above, with byte equality verified again before PR creation.

This qualifies only foreground Core SIGKILL and explicit recovery on the named
isolated fixture. It does not establish Console/session or helper failure
continuity, a kill exactly inside a collector syscall, dynamic neighbours, NAT,
VPN, all-anchor/table/state mutation coverage, installed service confinement,
hardware throughput, appliance support or full M1 acceptance. Parent #16 and the
M1 gates remain open. Emulated timings establish bounded exchanges, not a
performance claim. No live lab service or appliance was touched.
