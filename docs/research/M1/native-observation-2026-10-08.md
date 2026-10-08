# M1 native observation and boundary research

Date: 2026-10-08. Status: initial research increment; M1 remains open.
The maintainer merged the foundation specification and authorized development.
This checkpoint runs a clean, committed candidate inside a disposable OpenBSD
7.9 AMD64 snapshot. It does not install an Arxwall service or qualify the appliance.

## Inputs and evidence

The [aggregate receipt](native-observation-2026-10-08.json) records the tested
source revision, source/Go-binary hashes, exact builder image, 14 installed
patches, native utility hashes and
all command/probe outcomes. The launcher uses QEMU 11.1.1 TCG on Darwin ARM64,
four virtual CPUs and 4096 MiB. It has no host mount or external guest egress;
only loopback SSH is forwarded. The baseline image is unchanged after teardown.
The baseline's patch list is an input fact, not current-errata acceptance.

## Observation and privilege results

| Candidate read | Root | UID 32767 | Consequence |
|---|---|---|---|
| OS identity, interfaces, interface counters, numeric routes | Successful | Successful | Do not grant PF privilege to ordinary inventory reads |
| PF aggregate status and label accounting | Successful | `/dev/pf` permission denial | Isolate the operations that actually require native privilege |
| Allowlisted daemon checks | NTP process check succeeds; DHCP/Unbound/IKE checks return failure | Same results | A failed check does not mean a daemon or capability is absent; process presence does not prove time synchronization |

The PF label output contains accounting/limiter headings even with no labeled
rule rows. Interface byte totals appear on both link and address rows: a collector
must not count the same interface repeatedly. These synthetic fixtures describe
this image's format, not a finished parser or all rule/route/network profiles.

The [synthetic fixtures](../../../tools/native-spike/testdata/README.md) retain
these native formats with only trailing whitespace removed. Their exact original
and fixture hashes are recorded in the receipt.

## Boundary findings

`getpeereid` identifies both the root client and a separately connected UID/GID
32767 client in the native C socket probe. This supplies an OS mechanism candidate;
it does not implement helper authorization, socket ownership or descriptor rejection.
The C unveil probe permits its selected read, denies writing it, hides an unrelated
file and rejects widening after the policy is locked. It does not confine Go.

Inherited pledge probes must be interpreted individually. `stdio`, `stdio rpath`,
`stdio ps` and `stdio proc` abort. The `stdio rpath proc` profile passes the Go
1.27.1 scheduler/allocation/GC workload, as does the broader runtime control.
The broader read-process profile starts Go but denies several child operations.
A single promise list cannot be treated as proof that all fixed utilities remain
usable. The pinned Go syscall package also tries to raise its descriptor soft limit
at initialization. The production design must distinguish startup from confinement
after initialization and preserve explicit resource caps.

The builder image enabled password/interactive authentication and empty passwords.
Rewriting `authorized_keys` alone did not reject the bootstrap connection. The
launcher now requires public-key authentication with one explicit authorized-key
file, disables the other authentication paths and forwarding, validates and reloads
the fixture's SSH daemon, and proves the bootstrap connection is rejected while
the new key succeeds. This occurs before the read-only baseline and affects only
the disposable guest. It does not prove which method the earlier connection used.

## Limited no-change evidence

The six selected configuration files, main PF rules, forwarding flags and started
service inventory remain unchanged across the read/security probes. Rendered route
activity counters change naturally; excluding only reference/use counters leaves
identical topology under a strict format check. This is limited research evidence,
not NOCHANGE-01 forwarding, restart, state preservation or dual-stack acceptance.

## Next implementation gates

1. Choose and qualify the Go/native binding for in-process confinement and Unix
   peer credentials. No external Go module or production C helper is selected here.
2. Complete per-operation sandbox profiles and confirm current OpenBSD errata;
   add populated label/rule, large-inventory and alternative topology fixtures.
3. Implement bounded parsers, the fixed caller-authorized helper and generation
   cache, with the M1 process/output/deadline/resource and rejection tests.
4. Finalize management wire/authentication vectors before CLI/Console consumers.
5. Run independent native forwarding/no-change/restart and manual UI acceptance.

The local foundation, race and cross-build gates test development tooling. Native
Go race support, measured hardware performance, a released firewall and M1 closure
are not claimed. Local checks pass 23 Python regressions and seven Go tests,
including host race execution; the research binary also cross-builds for OpenBSD.
Raw receipts, keys and kernel diagnostics remain in ignored `.tools/`.
