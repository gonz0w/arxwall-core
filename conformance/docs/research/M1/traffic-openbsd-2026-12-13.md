# OpenBSD traffic history qualification

December 13, 2026 · [Core #137](https://github.com/gonz0w/arxwall-core/issues/137)
· [Test design](../../testing/M1-traffic-window.md)
· [Sanitized measurements](traffic-openbsd-2026-12-13.json)

The development Console on OpenBSD kept the selected interval pinned after
Core collected a newer sample. Both the full page and the HTMX fragment
matched the earlier history. Restarting Core expired that evidence. Neither
representation substituted current readings or left the old chart visible.

## Candidate and environment

Core, Console and Conformance came from the same clean [signed revision](https://github.com/gonz0w/arxwall-core/commit/6268a1778727bd7558618a9c984fefa32aa99cf0).
GitHub verified the signatures on both candidate commits. Each has an author
sign-off. The native runs used separate disposable OpenBSD 7.9 amd64 snapshots
under QEMU 11.1.1 TCG on macOS 27.3 arm64 with four guest CPUs and 4096 MiB.
The guest used restricted networking with SSH forwarded only on host loopback,
no host mounts and no graphical display.

The independent run built Core and the CLI inside OpenBSD with Go 1.27.1
and CGo. The pure-Go Console and independent checks were cross-built for
OpenBSD. Both guests verified the same Console executable by SHA-256.
The two source inventories include the adapter, uPlot distribution, license,
integrity manifest and template. The receipt combines 375 distinct inputs at
repository-relative paths, checked against the candidate Git blobs.

## What ran

- **Guest components.** All 96 required tests and fuzz seed groups across
  eight probes passed. This includes the ten concurrent preview requests,
  interval clipping, zero, gaps and the maximum window. Those preview
  tests use synthetic management replies through the test binary. The
  opt-in browser servers wait for an operator and are excluded from the
  automated count.
- **Independent HTTP and CLI.** The installed development executables used
  separate credentials and real loopback counters. After a refresh, the
  checker read the last complete interval of the earlier generation in
  both representations. It independently checked source rows, SVG geometry,
  weighted summary, link targets and selected right endpoint. Restarting
  Console invalidated the session. After a Core restart the API, CLI, page
  and fragment all reported expiry. The guest also exercised fixed public
  vectors for cases real observations cannot reliably produce.
- **Isolation.** Both guests rejected the initial bootstrap key after
  rotation and preserved configuration, PF rules, forwarding, route
  topology and the respective service comparisons. Both exited and
  verified the original image hash. Private diagnostics, credentials and
  host or guest inventories stay outside this receipt.

## Why the first attempts did not qualify

Two Console runs at `f3b2528` passed their test assertions but failed
process-name preservation. A private comparison traced the difference to
startup build processes including `make` and `ctfconv`. Preparation now
waits for two matching complete name sets without those build tools.
The successful run took seven samples. The harness stops after 24 samples
if the guest stays busy. It never discards a process from the measured
snapshots or repeats a failed comparison. Process names alone cannot
establish daemon health or continuous process identity.

## Resource results

The [resource pilot](../../testing/M1-resource-pilot.md) passed its
measurement and recovery checks. **Idle CPU exceeded the proposed limit.**
Core used 3.23 seconds of process CPU and accounted for another 1.38 seconds
in reaped children. Console used 0.01 seconds and the PF helper used 0.04
seconds. Core published 30 more generations during the five-minute interval.

| Measure | Observed in the VM | Proposed M1 goal |
|---|---:|---:|
| Combined warm RSS | 29.164 MiB | ≤ 128 MiB |
| Idle CPU, processes only | 1.0928–1.0933% of one core | < 1% |
| Idle CPU including reaped children | 1.5526–1.5532% of one core | < 1% |
| Full cached page p95 | 59.478 ms | < 250 ms |
| HTMX cached fragment p95 | 50.359 ms | < 250 ms |

The latency sample covers the pilot's cached **Access** page with ten
authenticated readers and 200 measured requests per mode. Traffic history
has separate correctness checks. The ranges bound sampling time and do
not account for all child activity crossing the measurement boundaries.
The VM had four interfaces, four addresses and 22 routes. It cannot establish
a physical CPU budget, the declared small or stress profiles, or a cause
for the observed CPU use. Retain the proposed limits under
[Core #146](https://github.com/gonz0w/arxwall-core/issues/146).

The independent run passed 187 component test and fuzz seed groups,
20 ordinary checks, 18 PF checks and 21 resource pilot checks. The pilot
includes the PF group. The portable composition separately passed 15 checks.

## Reproduction and limits

Use a clean checkout of the signed candidate on the approved host with the
pinned guest image, QEMU, SSH and Go inputs. Run the commands sequentially
from the repository root.

```sh
make native-spike-build
make -C console native-console
make -C conformance native-resources
```

The resource run includes the native read and PF compositions. Review both
private reports locally before publishing any sanitized measurements. The
[earlier browser runs](../../../../console/docs/research/M1/traffic-session-2026-12-13.md)
exercise the preview on loopback separately.

This qualifies foreground development binaries in the M1 guest. The normal
Console still serves the SVG and source table. The test does not enable the
interactive adapter in production, install an OpenBSD 8.0 package, test a
boot service or qualify forwarding or hardware. Safari measurements, manual
screen-reader review and [independent chart-data acceptance](https://github.com/gonz0w/arxwall-core/issues/147)
remain open.
