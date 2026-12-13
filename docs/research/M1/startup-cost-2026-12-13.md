# OpenBSD inventory startup costs

December 13, 2026 · [Core #146](https://github.com/gonz0w/arxwall-core/issues/146)
· [Inventory test design](../../milestones/M1/inventory-TDD.md)
· [Measurements and hashes](startup-cost-2026-12-13.json)

**Starting the program accounted for 21% of the measured CPU per utility.**
The parent spent another 9.40 ms outside the start interval. The reaped
child used 10.97 ms. A command that immediately returned success still
consumed 21.10 ms of combined CPU, compared with 25.77 ms for a real read.

The next useful experiment is to reduce the number of launches. The two
route commands cost 59.33 ms combined per round here. Any alternative must
keep table zero, separate family failure reporting, bounded output and
independent route verification. This PR leaves both commands in place.

## Results

Signed candidate `11058e3559cbac52e3150b78c9ab701e9fe40716` passed the
unprivileged inventory suite and separate root refusal. All 53 source
inputs matched their Git blobs. Three of six windows qualified, totaling
300 measured utilities and 300 controls. Each row below gives milliseconds
per command. Parent CPU includes the start interval. Combined CPU adds
parent and child time. The two elapsed columns are wall-clock durations.

| Command | Start elapsed | Total elapsed | Start CPU | Parent CPU | Child CPU | Combined CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Interfaces | 11.66 | 39.74 | 6.17 | 17.00 | 7.83 | 24.83 |
| Counters | 11.38 | 41.62 | 5.67 | 15.33 | 12.67 | 28.00 |
| IPv4 routes | 11.70 | 44.88 | 6.00 | 15.67 | 13.67 | 29.33 |
| IPv6 routes | 11.50 | 49.27 | 4.67 | 13.17 | 16.83 | 30.00 |
| Services | 11.80 | 34.76 | 4.50 | 12.83 | 3.83 | 16.67 |
| All utilities | 11.61 | 42.05 | 5.40 | 14.80 | 10.97 | 25.77 |
| All controls | 11.59 | 38.17 | 5.77 | 14.97 | 6.13 | 21.10 |

The startup result includes 4.53 ms of parent system CPU per real launch.
The control used 82% as much combined CPU as the utilities on average.
That ratio is descriptive. The service command was cheaper than its paired
control, so subtraction cannot reliably isolate each utility's useful work.

| Window | Mean host CPU | Peak host CPU | Utility CPU per command | Control CPU per command |
| --- | ---: | ---: | ---: | ---: |
| 1 | 80.8% | 97% | Excluded | Excluded |
| 2 | 48.8% | 65% | 25.70 ms | 20.20 ms |
| 3 | 46.3% | 49% | 23.50 ms | 20.60 ms |
| 4 | 53.4% | 82% | Excluded | Excluded |
| 5 | 55.0% | 81% | Excluded | Excluded |
| 6 | 55.3% | 76% | 28.10 ms | 22.50 ms |

The JSON retains the excluded windows. For each accepted arm, sum user and
system nanoseconds for the desired phase, divide by the sum of `Count` and
divide by one million to obtain average milliseconds. Rounded columns may
differ slightly from the sum.

## What the experiment measures

Core #176 left five utility launches per ten-second generation. The
[earlier service runs](../../../conformance/docs/research/M1/idle-cpu-2026-12-13.md)
charged most CPU to Core and its reaped children and varied substantially
across boots. This diagnostic asks which part of a fixed launch consumes
CPU. It leaves the live collection interval and data sources alone.

Each window runs 20 rounds in one unprivileged test process after one
unmeasured warm-up round. Each utility runs next to a dynamically linked
guest executable whose main function returns zero. Both arms use the same
bounded executor, environment, pipes, process group, exit observation and
sole wait. The first arm alternates by round and utility. The starting
utility rotates across rounds. The control includes loading its own image,
running its startup code, draining empty streams and reaping. It estimates
the cost of a minimal command lifecycle. The real utilities may have
different loader costs and output sizes.

The diagnostic brackets Go's `Cmd.Start` through installation of the cleanup
guard. Parent CPU uses process-wide user and system time. That includes
other test runtime threads. The outer measurement also covers pipe setup,
draining, exit observation and reaping. The child counter covers the entire
reaped child. It cannot separate its loader from utility work. The parent
startup interval is a subset of parent time. Elapsed times can overlap
child execution. CPU uses coarse guest accounting, so compare aggregate
totals. No command output, process IDs or host command lines are published.

## Host controls and reproduction

The host has 18 logical CPUs. The Core CI runner was stopped before testing.
macOS `iostat` samples aggregate non-idle CPU once per second, discarding
each since-boot row. Admit a batch when the last three samples average at
most 50% busy. Require at least three samples while it runs, a mean at most
60% and a peak at most 80%. Sampling includes QEMU, SSH, warm-up and the
final overlapping second. These limits bound observed load without reserving
host cores. They cannot exclude brief preemption or differences between cores.

The first guest at `de6fcecd32325b877b642bc23d28b56026962f85` passed the
root and unprivileged inventory checks. No eligible three-second interval
appeared in 60 samples. It supplied no timing results. A separate host-only
wait for sustained spare capacity expired before starting a guest. The next
candidate shares 600 preflight samples across at most six batches. Thresholds
stay fixed. Stop after three admitted windows.

From a clean checkout of the measured revision on the approved Mac, with
the pinned OpenBSD 7.9 amd64 snapshot and the runner stopped, run

```sh
ARXWALL_INVENTORY_STARTUP=1 make native-inventory
```

Each snapshot uses four emulated CPUs, 4096 MiB, restricted networking,
loopback SSH, no host mounts and no VNC. The harness requires bootstrap
key rejection, identical source inputs, stable observation snapshots,
teardown and an unchanged base image. The ordinary inventory suite checks
root refusal separately. The controlled cross-UID service fixture is outside
this experiment.

PERF-01 stays open. This back-to-back diagnostic cannot establish five-minute
service CPU, production hardware cost, forwarding capacity or release readiness.
