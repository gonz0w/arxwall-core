# OpenBSD native capability map

Baseline: OpenBSD 7.9 AMD64, observed current release on 2026-10-08.
Versioned manuals govern qualification; unversioned/-current material is discovery
only and may describe behavior absent in the release.

| Facility | Candidate use | Boundary and qualification |
|---|---|---|
| [PF](https://man.openbsd.org/OpenBSD-7.9/pf.conf) | Stateful filtering/NAT, labels/tables, normalization, limits, SYN protection and queues | Profile-specific semantics; old states and bridged SYN behavior need tests |
| [pfctl](https://man.openbsd.org/OpenBSD-7.9/pfctl) | Read summaries, syntax validation and controlled rule loads | Fixed operation/argv allowlist; syntax validity does not prove reachability |
| [pflow](https://man.openbsd.org/OpenBSD-7.9/pflow) | Historical permitted-state flow export | Selected states and delayed exports; not a complete live/blocked traffic stream |
| [pflogd](https://man.openbsd.org/OpenBSD-7.9/pflogd) | Bounded rule/deny evidence | Logging coverage, rate/retention and gaps must be visible |
| [rdomain](https://man.openbsd.org/OpenBSD-7.9/rdomain) | Separate routing/address spaces | Explicit inter-domain policy and interface ownership |
| [wg](https://man.openbsd.org/OpenBSD-7.9/wg) | WireGuard tunnel profiles | Reachability/keys/routes/access policies and NAT behavior need independent clients |
| [iked](https://man.openbsd.org/OpenBSD-7.9/iked) | IKEv2/IPsec and VPN NAT traversal | Peer/client interoperability, routing and key lifecycle |
| [dhcpd](https://man.openbsd.org/OpenBSD-7.9/dhcpd) | DHCPv4 and lease-linked PF tables | Leased addresses are not authenticated device identity; not a DHCPv6 server claim |
| [rad](https://man.openbsd.org/OpenBSD-7.9/rad.8) | IPv6 router advertisements | Preserve required control traffic; qualify prefix changes and ISP delegation |
| [dhcpleased](https://man.openbsd.org/OpenBSD-7.9/dhcpleased) | WAN DHCPv4 client | Renew/rebind/failure and routing effects |
| [Unbound](https://man.openbsd.org/OpenBSD-7.9/unbound) | Default local validating resolver; explicit external forwarding | Basic gateway works independently; query policy/bypass limits explicit |
| [CARP/pfsync](https://www.openbsd.org/faq/pf/carp.html) | Gateway address and PF state failover | L2/provider support; secure sync network; configuration/VPN state distinct |
| [relayd](https://man.openbsd.org/OpenBSD-7.9/relayd) | Optional health-checked service publishing | TLS termination is deliberate; not a universal WAF or payload inspection claim |
| [bgpd](https://man.openbsd.org/OpenBSD-7.9/bgpd), [ospfd](https://man.openbsd.org/OpenBSD-7.9/ospfd) | Optional dynamic routing profiles | Separate policy/availability/test design |
| [pledge](https://man.openbsd.org/OpenBSD-7.9/pledge), [unveil](https://man.openbsd.org/OpenBSD-7.9/unveil) | Process/syscall/filesystem reduction | Qualify Go runtime/thread/descriptors before claiming confinement |
| [syspatch](https://man.openbsd.org/OpenBSD-7.9/syspatch), [sysupgrade](https://man.openbsd.org/OpenBSD-7.9/sysupgrade) | Native OS maintenance | Recovery/storage/boot/compatibility design precedes automated upgrades |

## Explicit gaps

UPnP IGD/NAT-PMP/PCP need a mapping service around PF. No dependency is selected.
DHCPv6 server support, IPv6 delegation management, PPPoE and multi-WAN need exact
release/profile research; client mechanisms are not automatically server support.
IDS/IPS backend compatibility and resource budgets need native evidence.
Encrypted application payload inspection requires deliberate termination or other
available plaintext; ordinary forwarding cannot reveal it.

The existing appliance remains OPNsense during development. No benchmark, install,
packet capture or configuration mutation is authorized merely by this map.
