# Arxwall security model

Status: Proposed, initial design review. Scope: gateway, management plane,
configuration, telemetry and future controlled mapping service.

## Assets and trust boundaries

Protect enforced network policy, availability, management authority, VPN keys,
configuration generations, recovery material and confidential traffic metadata.
WAN clients, compromised LAN devices, DMZ services, VPN peers, browser content,
threat feeds and extension inputs are untrusted. An authenticated operator is
authorized only for permitted operations; successful authentication does not make
request contents safe. Root compromise and hostile firmware are outside the
application boundary, although exposure and dependency reduction mitigate risk.

## Threats and required controls

| Threat | Required response and test |
|---|---|
| WAN or untrusted-zone management access | Private bind/interface policy, authenticated transport and default denial; native reachability tests |
| Command/configuration injection | Typed bounded fields, fixed executable/argv, controlled environment and private staging; parser fuzz/negative tests |
| Forged local helper client | OpenBSD peer credential check plus socket ownership; wrong-user and direct-socket tests |
| CSRF, stolen sessions, hostile Host/Origin | Same-origin checks, CSRF tokens, throttled login, bounded sessions, secure cookies and log redaction |
| Renderer/XSS attack | Contextual Go template escaping; malicious names tested in HTML, JSON and charts |
| Stale plan or external administrator changes | Generation binding and drift rejection; concurrent mutation tests |
| Lockout or interrupted apply | Independent deadline/journal and local-console recovery; failure injection at every apply stage |
| Observation overload | Shared collection, time/output limits, bounded cardinality/retention; pressure tests with forwarding load |
| Mapping used to expose another host | Network-scoped enablement, requester validation, forbidden targets/ports, lease quotas and expiry tests |
| Compromised dependency/feed | Explicit provenance and review, bounded inputs, staged updates and revocation; dependency inventory |
| DNS/VPN bypass | Honest traffic visibility, explicit egress policies and native dual-stack tests; no universal bypass-prevention claim |
| Forged telemetry or missing records | Mark source/time and gaps, separate observation from intent; never automatically grant access |
| Secret/config export leakage | Private modes, encrypted export design, redacted diagnostics and recovery drills |

## Management and privilege

M1 exposes loopback only and uses an SSH tunnel for remote development access.
A random local bootstrap credential, short bounded sessions, CSRF, origin checks,
and login throttling protect all views. Credentials are neither committed nor
included in ordinary logs/diagnostics. Public HTTPS administration, account roles,
credential rotation and remote recovery require a later access design.

Console and ordinary management run unprivileged. Native access has an explicit
allowlist and minimum service identities. External applications never acquire
privilege merely by appearing in the interface. No arbitrary in-process privileged
plugin loading. Separate processes are not automatically sandboxed; pledge/unveil,
file descriptors, sockets and resource limits must be tested together.

## Extension and update policy

Prefer base OpenBSD facilities. For unavoidable dependencies, review source,
license, maintainer history, privileges, attack surface, update cadence, advisories,
reproducibility, testability and removal/recovery behavior. Pin versions and inputs;
signing proves provenance, not safety. Application additions require an ADR and
a Test Design with native failure behavior. Protocol implementation written here
is subject to the same standard.

Policy feeds are security inputs and get source provenance, size/age limits,
last-known-good handling and operator-visible changes. Automatic policy learning,
opaque threat scores and automatic broad allow rules are excluded initially.

## Recovery evidence

Security acceptance uses exact candidate revisions on disposable OpenBSD systems.
Test existing forwarding and fresh management connections under controller,
helper, disk and network failures. Test IPv4 and IPv6 separately. Preserve required
IPv6 control traffic; dropping all ICMPv6 is not a supported hardening profile.
No experiment runs on the live fiber gateway, NAS disks or Proxmox workloads.
