# M1 independent forwarding peer fixture

Status: Candidate design/implementation; [schema 2 native pass](../research/M1/pf-version-forwarding-2026-10-11.md) recorded at the named candidate. The [schema 1 peer-only native pass](../research/M1/forwarding-fixture-2026-10-11.md) predates the version oracle and cannot qualify its expanded gates.
Parent: [Conformance #16](https://github.com/gonz0w/arxwall-conformance/issues/16).
Apply Core M1-008/M1-009 / NOCHANGE-01 / RESTART-01 / BUILD-01 under its
[Test Design](https://github.com/gonz0w/arxwall-core/blob/11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242/docs/milestones/M1/TDD.md).

This fixture establishes independently controlled traffic peers and a scoped
main-ruleset version oracle before actual Core/Console/helper failure scenarios. It does not qualify
those product failures or close the parent acceptance gate.

## Owned topology and preparation

Three fresh OpenBSD 7.9 AMD64 snapshots share the pinned immutable base image.
Gateway: four TCG CPUs/4,096 MiB. Each traffic peer: two TCG CPUs/1,024 MiB.
There are two private point-to-point UNIX stream links: source↔gateway and
gateway↔destination. No source↔destination link, host bridge/tap/mount or external
network exists. Each guest has a separate restricted user-network adapter with
only its ephemeral loopback SSH forward for management. Data never uses these
management paths. Public bootstrap keys are replaced and rejected on all guests.

Fixture-only setup assigns 198.18.0.0/24 and 198.18.1.0/24, plus
fd00:6172:7800:1::/64 and fd00:6172:7800:2::/64. Peers have explicit opposite-subnet
routes through the gateway and explicit static ARP/NDP neighbours for the known
fixture MAC addresses. Dynamic neighbour discovery is not qualified. Fixed unmanaged PF rules default-block data and admit
only source→destination TCP port 46464 plus IPv6 control traffic. TCP port 46465
has actual destination listeners but remains blocked at the gateway. Peer PF
rules are permissive within their isolated guests; this is a test topology,
not a proposed security policy or default product configuration.

Setup writes, PF enable/load, interface/routes and per-family forwarding-off
controls happen only before the preservation baseline. No product executable or
installed service runs in this slice. It cannot modify the live fiber gateway,
NAS, compute cluster or host network settings.

## Mandatory behavioral gates

| Gate | Required evidence |
|---|---|
| Actual native profile/source | Exact signed commits, selected bootstrap/driver/C/tool hashes, image/QEMU pins and guest patches; clean committed input selection |
| Unprivileged fixed peers | C peer root refusal; fixed allowlisted modes and literal endpoints; actual TCP echo from UID 32767 |
| Main-ruleset version contrast | Fixed read-only observer drops all real/effective/saved identities to UID/GID 65534 and removes supplementary groups; repeated reads keep the version; identical fixture reload changes it while rule text/checksum stay equal |
| Allowed/blocked-port contrast | Exact IPv4/IPv6 echo on 46464; local destination echo on 46465; source connections to 46465 fail before exchanging bytes |
| Routed-path contrast | Disable each gateway forwarding switch independently before baseline; new flow fails while gateway SSH remains available; restore and require successful echo |
| Established/new overlap | One already-established connection per family returns all 600 unique exact echoes without reconnect; 32 new connections/echoes per family overlap those streams |
| Preservation window | Both first echoes acknowledged over each stream's own stdout before baseline; compare all three guests' config files, fixture rules, PF rules/checksum, route topology, forwarding switches and started base services afterward; gateway main-ruleset version stays identical |
| Cleanup | Known owned unprivileged server stops and PID file disappears; all three QEMUs stop; management listeners refuse connection; immutable base and selected sources remain unchanged |

Peer frames are fixed eight-byte magic/sequence messages, never production
traffic. Response counts and identities must be exact; exit zero or a partial
receipt cannot qualify. Socket connect/echo deadline: three seconds. Established
streams send 600 echoes with 100 ms spacing, retain one connection and require
50–120 seconds reported elapsed time. Launch each stream only after the preceding
stream confirms its first echo; both continue concurrently through baseline and
fresh flows. The bounded, strictly typed first-echo acknowledgement arrives over
the already-established SSH stdout channel; no readiness file/polling handshake
is needed. A process start or final receipt cannot substitute for this
acknowledgement. The controller waits at most ten seconds for each acknowledgement,
captures at most 4,096 combined stdout/stderr bytes and owns/stops the SSH process
group. A failed or partial stream is never retried within the run.
Fresh bursts make 32 connections at 50 ms
spacing; families launch sequentially over management SSH while both streams
continue. Simultaneous management handshakes are not qualified. Receipts record timings; TCP retransmission is not measured. This proves
bounded application-level delivery, not absence of packet loss, throughput or
resource/latency acceptance. The server caps active clients at 64 and expires at
180 seconds; all guest processes are disposable and controller-owned.

The route comparison omits mutable reference/use columns using the existing
reviewed bootstrap comparator. Running actual product failure/restart cases under
continuing flows, packet/UDP/NAT/VPN,
stress/resource budgets, browser and hardware/full M1 acceptance remain open.

Snapshots batch the same five approved bootstrap readers, fixture-file hash and
verbose PF status into one SSH call per guest. Length-framed output preserves
each command's bytes, including trailing newlines; missing, reordered, truncated,
extra or oversized fields fail. The fixed shell commands use no temporary files.
This reduces handshake time without shortening streams, reducing echo counts,
skipping a comparison or admitting a window after either stream ends.

## Independent main-ruleset version observer

The fixed C observer opens only `/dev/pf` with `O_RDONLY`, `O_CLOEXEC` and
`O_NOFOLLOW`, then drops all real/effective/saved UID/GID values to 65534 and
removes supplementary groups before its sole ioctl, `DIOCGETQUEUES`. It verifies
the credentials and descriptor flags, closes the descriptor before output and
reports only bounded version, zero queue count, credential and cleanup facts.
Unexpected arguments and direct unprivileged invocation must fail before opening
PF. There is no persistent observer, reader transaction, created account or
installed service. This fixture reader makes no pledge-confinement claim.

The [kernel implementation](https://github.com/openbsd/src/blob/master/sys/net/pf_ioctl.c)
returns the main ruleset's active version in `pfioc_queue.ticket` even with zero
queues. In contrast, `DIOCGETRULES` returns an independently allocated reader
transaction ticket; comparing those handles cannot establish version continuity.
The [PF ABI header](https://github.com/openbsd/src/blob/master/sys/net/pfvar.h)
defines the queue query. These upstream references explain the choice; controls
on the pinned OpenBSD 7.9 guest establish actual qualification.

Before starting the traffic server, the gateway observer must return the same
version on repeated reads and after normal rule/status snapshots. Reloading the
identical owned fixture file must change that version without changing rule text
or checksum; a subsequent observer/snapshot read must keep the new version.
Setup and reload happen exclusively before baseline on a fresh disposable guest.
The traffic window must preserve this same version through both established
streams and fresh bursts, alongside all existing traffic/preservation gates.

Schema 2 receipts require every observer fact, numeric equality/inequality and
rule/checksum hash comparison; success flags alone cannot qualify. Generation
zero is a valid observed integer, while missing, boolean or out-of-range values
fail. Historical schema 1 receipts cannot qualify this new gate. Scope is the
gateway main ruleset: this does not establish an all-anchor, table, state, queue
configuration or counter-mutation oracle. Source readback, binary, relevant native
headers and base compiler/tool hashes are recorded for the selected candidate.

## Run and report

Run with a sibling `../arxwall-core` checkout containing the approved native VM
bootstrap/pins. Both repositories must be clean and committed before native
execution. The host needs pinned QEMU 11.1.1, OpenSSH and zstd; the reused
bootstrap verifies/caches the pinned image assets. All three peers compile with
the guest base compiler. The qualified host/profile is recorded in the receipt.

```sh
make check lint test secrets go-check
make native-forwarding
```

Keep full diagnostics under ignored `.tools/`. Promote only named counts,
configuration/source/tool hashes, boolean outcomes and scoped timing/limitations.
No keys, raw state/configuration dumps or private inventory belong in public
evidence. A failed attempt remains failed even if the VMs clean up successfully.
QEMU [UNIX stream networking](https://www.qemu.org/docs/master/system/invocation.html#network-options)
and OpenBSD 7.9 [ifconfig](https://man.openbsd.org/OpenBSD-7.9/ifconfig.8) /
[PF](https://man.openbsd.org/OpenBSD-7.9/pf.conf.5) are the preparation references;
actual pinned native execution supplies qualification.
