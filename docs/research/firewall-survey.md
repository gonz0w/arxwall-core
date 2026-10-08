# Open-source firewall design research

Review date: 2026-10-08. This is a comparative first pass, not an exhaustive audit
of every historical firewall. Findings inform proposed designs; they do not imply
copied code, accepted dependencies or native OpenBSD compatibility.

## Appliances and routing platforms

| Project | Evidence and useful design direction | Arxwall treatment |
|---|---|---|
| OPNsense | [Reporting and Insight](https://docs.opnsense.org/manual/netflow.html) combines flow export and local traffic analysis | Keep meaningful traffic drilldowns; organize around operator workflows |
| pfSense CE | [Configuration backups](https://docs.netgate.com/pfsense/en/latest/backup/configuration.html) cover backup/restore and encrypted export | Make recovery a product capability; CE/Plus scope must be evaluated separately |
| VyOS | [Candidate/active/saved configuration and commit-confirm](https://docs.vyos.io/en/rolling/cli.html) expose change lifecycle | Borrow review and timed confirmation concepts; implement native recovery explicitly |
| IPFire | [Zones](https://www.ipfire.org/docs/configuration/network/zoneconf) and [host/network groups](https://www.ipfire.org/docs/configuration/firewall/rules) simplify policy | Named networks/services and access matrix |
| OpenWrt | [Firewall overview](https://openwrt.org/docs/guide-user/firewall/overview) describes fw4/nftables | Learn compact configuration; Linux enforcement is not an OpenBSD backend |
| NethSecurity | [Administrator manual](https://docs.nethsecurity.org/docs/administrator-manual) groups firewall, multi-WAN, VPN and objects | Study task grouping and integrated administration; select capabilities individually |
| Endian Community | [Community platform](https://www.endian.com/en/community/) integrates VPN and security functions | Examine setup and status workflows; distinguish community/commercial features |
| PFFW | [Project source](https://github.com/sonertari/PFFW) supplies an OpenBSD PF interface/appliance | Direct native comparison for rule editing, monitoring and packaging |
| UTMFW | [Project source](https://github.com/sonertari/UTMFW) supplies an OpenBSD security appliance | Study integration/inspection boundaries without adopting its stack |
| Shorewall | [Project overview](https://shorewall.org/) describes a higher-level Linux gateway configuration tool | Historical policy-abstraction reference; maintenance status needs separate review |

## Adjacent tools and research backlog

[nftables tracing](https://wiki.nftables.org/wiki-nftables/index.php/Ruleset_debug/tracing)
provides an example of explainable rule evaluation.
[firewalld zones/policies](https://firewalld.org/documentation/concepts.html)
illustrate reusable trust/policy grouping.
[Cilium Hubble](https://docs.cilium.io/en/stable/observability/hubble/index.html)
illustrates flow/service visualization; its Linux/Kubernetes architecture is not
an adopted dependency. [MiniUPnP](https://github.com/miniupnp/miniupnp) is a mapping
protocol candidate requiring later implementation/security review.
[Suricata](https://docs.suricata.io/en/latest/ips/ips-concept.html) is an IDS/IPS
candidate; upstream inline concepts do not qualify an OpenBSD deployment.

Expand the survey during relevant spikes: m0n0wall, IPCop, Smoothwall Express,
Gargoyle, ferm, UFW, Vuurmuur and other policy front ends; Snort, Zeek and
CrowdSec for later detection/remediation concepts; Calico and other workload
policy systems for visualization/integration concepts. Check actual source
licenses, edition boundaries, release/maintenance history and OpenBSD backends
before classifying them as dependencies. Security Onion's current
[license](https://docs.securityonion.net/en/3/main/license/) is ELv2; do not label
all source-available security products as open-source firewall equivalents.

For each later deep review, record primary source/revision, operation, UX behavior,
privilege/update model, recovery, observability, licensing and native limitations.
Select ideas for clear outcomes rather than maximizing copied feature count.
