# Disposable native observation research

This is the first M1 research increment, not an installed helper or firewall.
The Go executable has a fixed read catalog and bounded subprocess capture. The
small C program exercises OpenBSD's libc peer credentials, unveil and inherited
pledge behavior without adding a Go module dependency. Neither is a public
management contract or an approved production sandbox.

## Run

Use Python 3.14.7, the repository's pinned Go toolchain, QEMU 11.1.1, zstd and
OpenSSH on the development host. Never point this launcher at the live gateway.

```sh
make native-spike
```

The launcher verifies the pinned compressed/expanded OpenBSD 7.9 builder image,
boots a disposable QEMU snapshot with four virtual CPUs and 4096 MiB, permits
only loopback SSH forwarding, and supplies no host filesystem mount. Guest
outbound network access is disabled. It replaces the publicly distributed builder
bootstrap key with an ephemeral key, applies a key-only SSH fixture configuration
and reloads the guest SSH daemon, then verifies the old bootstrap connection is
rejected before staging probes. These fixture changes precede the read-only
comparison baseline. No package update,
PF reload, route/interface write or persistent product service occurs.
An existing verified FWS image cache may supply the inputs without downloading:

```sh
make native-spike-build
python3 tools/native-spike.py --cache-from /absolute/path/to/verified/openbsd-cache
```

The baseline has its own existing patch level, recorded with `syspatch -l`.
This isolated lane does not update it or establish current-errata qualification.
The image is third-party test infrastructure, not an Arxwall distribution.
[Provenance](../native-vm-provenance.json) records the inspected BSD Cloud source
for the QEMU/SSH setup and the [pins](../native-vm.json) identify VM inputs.

## Output and interpretation

Completed attempts replace `.tools/native-spike-report.json` only after VM
teardown and baseline checksum verification. Receipts record source/input/binary
hashes, the Git revision and working-tree state, patch level, command outcomes,
peer IDs, confinement probes and independent before/after observations. Native
command output and kernel diagnostics remain private in ignored `.tools/`.
Commit only a reviewed aggregate and explicitly synthetic, sanitized fixtures.
A failed preparation leaves no completed receipt at the latest-report path.

The read catalog is OS identity, interfaces, interface counters, numeric routes,
PF aggregate status, labeled accounting and four allowlisted daemon checks.
Read results distinguish command success, nonzero exit, signal termination,
failed execution, timeout and output limit. A daemon check failure is not proof
that a service is absent; future collectors must distinguish disabled/stopped,
unavailable and permission failure using a qualified contract.

Each Go read has a three-second deadline and a shared four-MiB stdout/stderr cap;
its environment is fixed and its process group is terminated after execution.
The research executable does not implement the M1 fifteen-second generation
budget, public authentication, cache, socket server or production output parser.
Tests cover cap/deadline/environment/exit/signal behavior; later helper tests must
prove descendant cleanup and caller/descriptor rejection on the target OS.

The snapshot comparison covers six selected configuration files, main PF rules,
forwarding flags, rendered route topology and started-service inventory. Route
reference/use counters are deliberately excluded from topology comparison, with
strict header/column checks. This limited comparison is not the complete M1
NOCHANGE-01 test or an independent forwarding/restart/IPv6 acceptance test.
A probe's exit zero may contain failed child reads: inspect the individual
operation outcomes. Pledge profiles that abort or block reads remain findings,
not successful sandbox qualification.

## Test and integration boundaries

`make check lint test secrets go-check go-race native-spike-build` checks the
host tooling and Go probe. GitHub runs those checks on the private local runner;
it does not automatically launch the native VM. Native C probes compile using
the disposable guest's base compiler. No production helper choice, CGo bridge,
external syscall library or service installation is selected by this research.
Go's eventual in-process confinement and exact native read privileges must be
qualified before implementing privileged collectors.
