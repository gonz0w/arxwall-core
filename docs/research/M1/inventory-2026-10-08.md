# Unprivileged inventory component evidence

Date: 2026-10-08. Status: native component checkpoint; M1 remains open.
Related: [ADR 0006](../../adr/0006-unprivileged-inventory.md),
[inventory Test Design](../../milestones/M1/inventory-TDD.md),
[aggregate receipt](inventory-2026-10-08.json).

## Qualified inputs

Source revision: `c8b89b1d76306f64f013c03d4dab0bd23ee820bc`, clean at qualification.
Native inventory test binary SHA-256: `cec5b148fce2e218b44528e4714bd1655a272b94f9f5f7d43e7ba9fd7d60abf1`.
Every transferred/qualified source input is recorded and matches that revision.
The subsequent evidence commit changes documentation only.

OpenBSD 7.9 AMD64 runs in the pinned disposable QEMU 11.1.1 snapshot, with TCG
on macOS ARM64, four virtual CPUs, 4096 MiB, no host mounts or external guest
egress, and only ephemeral loopback SSH management. The bootstrap key was rejected
after private key rotation. Go 1.27.1, its verified archive, base Clang 19.1.7,
actual sys/wait.h, net/if.h and ifaddrs.h, kernel, oracle/utility and binary hashes
are recorded. The installed patch list is an input, not current-errata acceptance.

The fixture adds two synthetic IPv4 loopback aliases and one long IPv6 loopback
alias before baseline snapshots. It never touches the lab gateway, NAS, compute
hosts, host networking or persistent guest interface configuration.

## Native results

Both required probe processes exited zero. The root process executes the refusal
case separately; the complete remaining suite runs as UID 32767 (nobody).

| Check | Observed result |
|---|---|
| OS/profile and root boundary | Actual OpenBSD 7.9 AMD64 profile accepted for nobody; root collection refused with no facts |
| Interfaces and aliases | Names/indexes, reported MTU and complete IP address/prefix sets match independent Go net.Interfaces/Interface.Addrs |
| Byte counters | One record per link; values/MTUs match the separate getifaddrs oracle within independent before/after live-counter brackets |
| IPv4/IPv6 routes | Selected destination/zone/gateway/flags/MTU/priority/interface facts match separate route utility readings before and after the sample; only live Refs/Use accounting excluded from topology comparison |
| Parser and failure boundaries | Aliases, scoped/long IPv6, canonical prefixes, multipath, empty tables, absent MTU/locking, malformed output and list/text/numeric caps pass |
| Partial/canceled/uncollected results | Failed sections omit facts; valid sections survive; unknown networking after OS failure stays not-collected; parent deadline remains timeout |
| Subprocess boundaries | Combined stdout/stderr flood cap, timeout, closed stdin, stripped inherited test environment, failed launch and descendant-pipe cleanup pass |
| Lost child ownership | Regression consumes the owned child with an unexpected waiter; ECHILD returns native-error without invoking group signaling or returning facts |
| Selected no-change comparison | Six configuration files, main PF rules, forwarding flags, service inventory and route topology unchanged |
| Teardown | Disposable VM destroyed, ephemeral keys removed and baseline image hash unchanged |

The receipt retains success-only synthetic test output and hashes; private SSH
material, raw inventories, arbitrary stderr and kernel diagnostics remain in
ignored local receipts. A root-only test skip in the nobody suite is expected
because the separate required root probe passes that case. Fuzz seeds are also
exercised natively; native Go race execution is not claimed.

## Development gates and limits

The qualified source passed repository checks, lint, all 31 Python regressions,
secret scan, Go vet/tests with CGo enabled and disabled, host race tests, bounded
fuzzing and OpenBSD cross-compilation. The inventory fuzz run immediately before
this source commit executed 375,890 inputs without failure; a prior candidate
exceeded 750,000. These are bounded test runs, not exhaustive correctness claims.
Required GitHub checks use the private local runner.

Command contexts are three seconds and share a fifteen-second generation context;
combined output caps at four MiB. Parsers cap lines at 4096 bytes/16384 lines,
interfaces and link counters at 128, addresses at 1024 and routes at 4096 per
family. No raw diagnostics are returned. Pure-Go builds reject execution because
the waitid cleanup primitive is unavailable. These limits do not establish actual
hardware performance, memory targets or hard real-time kernel-wait containment.

## Remaining acceptance

This implements selected internal inventory reads, not a packaged daemon or public
management transport. The future scheduler must serialize Collect calls; startup
must qualify inherited descriptors, signals, resource limits and confinement.
Ownership-loss handling avoids collateral signals but cannot guarantee descendant
cleanup after another waiter has consumed the leader. Kernel-uninterruptible waits
and process-wide containment need separate availability qualification.

Separate reads are not atomic. Interface name/index alone does not establish a
lifetime across observations. No throughput, reset/lifecycle detection, generation
cache or retention is implemented. Alternate routing tables, VLAN/CARP/media
relationships, service health and PF labeled accounting remain separate work.
Current errata, hardware/performance, forwarding/restart, authenticated API,
CLI/Console/Conformance and complete M1 acceptance remain open.
