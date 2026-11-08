# Independent PF main-ruleset version and forwarding evidence

Date: 2026-10-11. Result: scoped native pass; management-failure acceptance remains open.
Related: [Test Design](../../testing/M1-forwarding-peer-fixture.md),
[sanitized schema 2 receipt](pf-version-forwarding-2026-10-11.json),
[Conformance #35](https://github.com/gonz0w/arxwall-conformance/issues/35),
[parent #16](https://github.com/gonz0w/arxwall-conformance/issues/16).

| Selected candidate | Exact qualification revision |
|---|---|
| Core bootstrap/read commands | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Conformance fixture/observers | `269608601f6ae3196686dfd54598b6ce3c41d427` |

Both repositories were clean and committed before execution. Selected input
bytes match the exact Git blobs and remain unchanged afterward. Contributor
commits have verified SSH signatures and author DCO trailers. This evidence-only
follow-up changes no selected native input. No Core, Console or product helper
executable or management-failure scenario runs in this slice.

Required foundation checks, lint, all 31 Python regressions, secret scanning,
normal/pure-Go tests and OpenBSD cross-builds pass. An initial direct host-Python
test invocation lacked the pinned PyYAML development environment and failed eight
foundation cases; the required Make targets use the pinned environment and pass.
Portable tests and cross-builds do not establish native product support.

Three disposable OpenBSD 7.9 AMD64 guests use the pinned immutable base, patches
001–014 and QEMU 11.1.1 TCG on ARM64 macOS. Gateway: four CPUs/4,096 MiB;
source/destination: two CPUs/1,024 MiB each. Two private UNIX stream data links
require source↔gateway↔destination transit. Management uses separate restricted
user networks and ephemeral loopback SSH. There is no host mount, bridge/tap,
external test network or direct source↔destination link. Bootstrap keys are
replaced and refused on every guest. The live fiber gateway, NAS and compute
systems are excluded.

Fixed C peers and the gateway observer compile natively with
`-Wall -Wextra -Werror -O2`. Source readback, selected source hashes, binaries,
base compiler/tools and relevant PF observer ABI headers are fingerprinted.
The observer opens only `/dev/pf` read-only with close-on-exec/no-follow flags,
drops real/effective/saved UID/GID to 65534 and removes supplementary groups
before its sole `DIOCGETQUEUES` call. Every successful receipt verifies those
credentials/descriptor flags and a successful close before output. Direct
unprivileged invocation and unexpected arguments fail before opening PF.
There is no persistent observer, reader transaction, created account or installed
service; this fixture reader makes no pledge-confinement claim.

## Mandatory main-ruleset contrast

All seven observer receipts report scope `main-ruleset`, zero queues, UID/GID
65534, zero supplementary groups and all descriptor facts true.

| Observation | Active main-ruleset version |
|---|---:|
| Before ordinary reads | 3 |
| Immediate repeat | 3 |
| After rule/status snapshots | 3 |
| After identical fixture-rules reload | 4 |
| Repeat/snapshot after reload | 4 |
| Before traffic preservation window | 4 |
| After complete traffic window | 4 |

All four control comparisons preserve rule-text/checksum hashes across ordinary
reads and identical reload. Therefore text/checksum equality alone would miss
the replacement that the active version detects. The reload occurs exclusively
before baseline in the owned gateway guest. Comparing independently allocated
`DIOCGETRULES` reader handles is not the oracle. Native controls qualify actual
OpenBSD 7.9 behavior, rather than assuming current upstream source matches it.

## Traffic, preservation and cleanup

All ten pre-baseline controls pass: live destination blocked-port listener,
allowed routed echo, blocked routed connect failure, independent per-family
gateway forwarding-off denial while management remains available, and exact
echo recovery after restoring forwarding. Static ARP/NDP and fixed unmanaged
ingress/egress PF rules belong solely to the test topology, not product defaults.

Each continuing stream acknowledges its first exact echo over its existing SSH
stdout channel before the next stream launches. No readiness polling handshake,
guest marker file or within-run retry is used. Both streams remain active through
all baseline snapshots and both sequential fresh-flow bursts. Snapshots batch the
same fixed readers into one SSH call per guest with bounded length framing that
preserves bytes and trailing newlines; no temporary guest artifact is written.

| Traffic | Connections | Exact echoes | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Established IPv4 | 1 | 600 | 66002 | 3 |
| Established IPv6 | 1 | 600 | 66002 | 4 |
| Fresh IPv4 | 32 | 32 | 1920 | 2 |
| Fresh IPv6 | 32 | 32 | 1920 | 2 |

All fourteen mandatory traffic receipts, twenty-one preservation comparisons
and fifteen mandatory qualification flags pass. Per guest, config files, fixture
PF file, rule text/checksum, forwarding switches, route topology and started base
services remain unchanged. Route reference/use counters are excluded from
topology equality. The owned server's UID/name are verified before termination,
its PID file disappears, all three QEMUs and their management listeners stop,
and the immutable image and selected sources remain unchanged. Private keys,
PIDs, raw native configuration/state and SSH/authentication diagnostics stay
ignored. Schema 1 historical receipts cannot qualify this expanded gate.

## Failed attempts and limits

Three preceding native candidates remain failed in the sanitized ledger:

| Candidate | Failed gate | Recorded outcome |
|---|---|---|
| `a53d3dcc5b9d017b368b653c99bdf03acaf48c07` | Stream readiness | IPv4 SSH reset before remote execution; no peer output; no traffic window |
| `7c718e7aafd2c7c848991fd2736fe8c5539c27b1` | Baseline overlap | At least one stream task completed before serial baseline reads finished; no fresh-flow burst qualified |
| `4a6734ec7bcf71bf26b793167c780bdaac9c15cd` | Stream readiness | IPv6 SSH exited without peer output before remote execution; no traffic window |

Every attempt passed the new PF read/reload contrast and ten pre-baseline traffic
controls; cleanup, image and selected-source checks passed. The final candidate
receives readiness on the stream channel and batches all snapshot reads. It
preserves every echo, overlap and comparison requirement. The underlying SSH
startup transport cause is unresolved; simultaneous management-handshake stress
is not qualified. Earlier peer-only fixture failures remain recorded in the
[historical evidence](forwarding-fixture-2026-10-11.md).

Scope is bounded application-level TCP delivery and gateway main-ruleset version
continuity in this emulated fixture. This does not establish an all-anchor,
table/state/queue/counter mutation oracle, packet-loss/retransmission measurement,
throughput/resource budgets, dynamic neighbour discovery, UDP/NAT/VPN, browser or
appliance support. Actual Core/Console/helper failure/restart cases and full M1
acceptance remain open. Parent #16 retains both unchecked acceptance criteria.
