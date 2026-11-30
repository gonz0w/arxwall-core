# Independent dual-stack forwarding fixture evidence

Date: 2026-10-11. Result: scoped native pass; parent M1 forwarding acceptance remains open.
Related: [Test Design](../../testing/M1-forwarding-peer-fixture.md),
[sanitized receipt](forwarding-fixture-2026-10-11.json),
[Conformance #33](https://github.com/gonz0w/arxwall-conformance/issues/33),
[parent #16](https://github.com/gonz0w/arxwall-conformance/issues/16).

| Selected candidate | Exact qualification revision |
|---|---|
| Core bootstrap infrastructure | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Conformance fixture | `88cea7608c972f8be99ca2b423e07fdfd0e73fb5` |

Both repositories were clean. All selected inputs match their named Git blobs and
current bytes, rechecked after qualification. Every Conformance contributor commit
has a verified SSH signature and author DCO. This evidence-only follow-up changes
no selected native source, harness, peer, test or Makefile input. Core supplies its
approved VM/bootstrap and preservation readers; no Core/Console/helper product
executable or failure scenario runs in this slice.

Required foundation checks, lint, 24 Python regressions, secret scanning, normal
and pure-Go suites and OpenBSD cross-builds pass. These are portable gates, not
native Go product qualification. The fixed C peers compile separately in each
actual OpenBSD guest with `-Wall -Wextra -Werror -O2`; source readback, guest
compiler/base-tool fingerprints and each peer binary hash are recorded.

Three disposable OpenBSD 7.9 AMD64 guests use the pinned immutable base, patches
001–014 and QEMU 11.1.1 TCG on an ARM64 macOS host. Gateway: four CPUs/4096 MiB;
source and destination: two CPUs/1024 MiB each. Two private UNIX stream data links
require source↔gateway↔destination transit; there is no direct peer link, host
bridge/tap/mount or external test network. Management uses separate restricted
user networks and ephemeral loopback SSH forwards. Each guest receives its own
private key; the public bootstrap key is refused afterward.

Only pre-baseline fixture setup writes interfaces, explicit opposite-subnet
routes, static ARP/NDP neighbours and fixed unmanaged PF rules in fresh guests.
The gateway default-blocks data except exact source-to-destination TCP port 46464
and IPv6 control traffic, with narrow ingress and egress rules. Destination port
46465 has live IPv4/IPv6 listeners but remains blocked through the gateway.
Peer PF rules are permissive within their isolated guests. These are test rules
and static neighbours, not product defaults or dynamic discovery qualification.

All ten pre-baseline receipts pass their required outcome. For each family the
local blocked-port listener echoes exactly, allowed routed TCP echoes exactly,
the blocked routed port cannot connect, disabling only that family's gateway
forwarding prevents a new connection while gateway management remains available,
and restoring forwarding recovers an exact echo. Expected denials return zero
connections/exchanges with a literal connect failure; they count as successful
negative controls rather than successful traffic.

Both continuing streams acknowledge their first exact magic/sequence frame
before the baseline is acquired. Each family's fresh-flow burst launches
sequentially over management SSH while both streams remain active. No product or
native configuration write occurs in the preservation window.

| Traffic | Connections | Exact echoes | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Established IPv4 | 1 | 600 | 66030 | 23 |
| Established IPv6 | 1 | 600 | 66013 | 14 |
| Fresh IPv4 | 32 | 32 | 1922 | 2 |
| Fresh IPv6 | 32 | 32 | 1920 | 2 |

Counts, identities, one connection per stream, 50–120 second stream duration and
three-second connect/echo bounds are mandatory. This proves bounded application
TCP delivery in this emulated fixture; it does not measure packet loss,
retransmission, throughput, sustained load or appliance performance.

All seven preservation comparisons pass for every guest: configuration files,
PF rule text, forwarding switches, route topology, started base service names,
fixture PF configuration and an independently read verbose PF checksum. Route
reference/use counters are omitted from topology equality; raw route hash changes
can reflect those counters. Rule text/checksum preservation does not establish an
exact PF generation ticket. Unprivileged fixed peer operations reject root;
the owned server's UID/name are verified before termination, its PID file is
removed and all three QEMUs and management listeners are disposed. The immutable
base image and selected inputs remain unchanged. Full raw native state, PIDs,
keys and private SSH/authentication diagnostics stay ignored.

Eight earlier attempts remain failed in the sanitized ledger. The first two
failed preparation (the second identifies a missing socket definitions header).
The next three failed the first routed IPv4 connection; static neighbour entries
did not substitute for the missing narrow egress rules. The subsequent three
passed the ten controls but failed overlapping traffic qualification when
concurrent fresh-flow SSH launches returned no peer receipt; the last diagnostic
identified a broken pipe during banner exchange before peer execution. The final
candidate serializes the two fresh-burst management launches while preserving
both continuing streams. The transport's underlying simultaneous-handshake cause
is unresolved and that stress case is not qualified. Cleanup and immutable-base
verification passed on every failed attempt; partial receipts never qualify.

Actual Core/Console/helper failure/restart cases, exact PF generation continuity,
dynamic neighbour discovery, simultaneous management-launch stress, UDP/NAT/VPN,
packet oracles, resource budgets, browsers, hardware and full M1 acceptance remain
open. Parent #16 retains both unchecked acceptance criteria. No live fiber gateway,
NAS or compute system was used or changed.
