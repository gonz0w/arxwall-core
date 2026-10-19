# Arxwall architecture baseline

Status: Proposed. Related: [product requirements](../product/PRD.md),
[security model](../security/threat-model.md), and [decisions](../adr/0001-program-boundaries.md).

## Component responsibilities

```mermaid
flowchart LR
  Browser[Browser] --> Console[Unprivileged Go and HTMX console]
  Console --> API[Authenticated management service]
  CLI[CLI] --> API
  API --> Observation[Bounded observation cache]
  API --> Planner[Validated change planner]
  Planner --> Broker[Restricted native broker]
  Broker --> Native[OpenBSD configuration and base daemons]
  Recovery[Independent recovery supervisor] --> Native
  Native --> PF[Kernel PF enforcement]
  Collectors[Native collectors] --> Observation
```

Core defines versioned public management contracts; Console and CLI use those
contracts with the same authorization, generation, error and job semantics.
No native execution occurs in HTTP handlers or templates. A native broker
accepts typed operations through a permission-restricted Unix socket and verifies
OpenBSD peer credentials. It never accepts arbitrary commands, shell strings,
file paths, executable names, environment settings or unchecked rule fragments.
Privilege belongs only to operations that require it. Exact M1 contracts live
in the [M1 engineering design](../milestones/M1/EDD.md).

PF and native daemons continue with their active configuration when the console,
management service, database or an integration is unavailable. A controller
outage cannot unload PF, stop VPN services, or broaden policy. Privilege reduction
uses separate users/processes and qualified pledge/unveil restrictions; a Go
runtime compatibility spike precedes sandbox claims.

## Configuration authority

Desired configuration is versioned; generated OpenBSD files are derived artifacts.
The active, confirmed and boot-persistent generations are distinct. Read-only
inspection does not imply adoption. Unmanaged host files remain unmanaged until
an explicit adoption/change workflow resolves ownership and drift.

Every plan binds to an observed generation and includes required capabilities,
rendered files, validation results, access impact and recovery material. A drift
check immediately before apply rejects stale plans. Operators can inspect rendered
PF configuration; unrestricted raw text edits are not an HTTP escape hatch.

## Apply and recovery sequence

M2 must finalize and prove this proposed transaction before shipping mutations:
validate typed input; render in private staging; run native syntax checks; compare
authority/generation; durably record previous and candidate generations; arm an
independent deadline; apply; verify a fresh authenticated management path;
explicitly confirm; then commit boot persistence. These are multiple native
operations, not an assumed atomic transaction across PF, interfaces and daemons.

The recovery supervisor is separate from the HTTP process, uses a monotonic
running deadline, and consumes a crash-safe journal. It starts before candidate
network services after reboot and restores any unconfirmed generation according
to a tested boot policy. Existing sessions are insufficient confirmation evidence.
Malformed journal, disk full, crash at each stage, clock changes, concurrent apply,
helper failure and console restart all need defined outcomes. PF state effects
and persistent secrets are included in recovery design; reloading old rules alone
does not prove that pre-existing states or connectivity were restored.

## State and telemetry

Control state stays local, with private ownership/modes and atomic file updates.
M1 uses an in-memory bounded observation cache; later durable jobs/configuration
storage gets an explicit ADR before selecting a database. Records distinguish
configured intent, kernel observation, stale data, unsupported capability,
permission denied and collection failure.

Counters and flow records have different timing. Interface counters support
near-live throughput; pflow supports historical permitted-state accounting.
Blocked traffic uses separately bounded PF log collection. Sampling, dropped
records, interface resets and collection gaps remain visible. Retention and
cardinality are bounded; observation cannot exhaust the forwarding appliance.
DNS names enrich display but do not prove application or user identity.

## Native scope and deployments

Routed gateways are the first profile. Bridged deployments, multiple uplinks,
IPv6 prefix delegation, redundancy and routing domains each need explicit native
qualification. CARP requires provider/network support; pfsync does not synchronize
all configuration or VPN/security state. Same-subnet traffic that never crosses
the gateway remains outside its enforcement path.

Optional ecosystem integrations use authenticated, versioned interfaces and
bounded caches. An unavailable NAS/FWS/DNS integration cannot remove rules or
silently widen access. No shared database or privileged cross-project coupling.

The [appliance peer transport ADR](../adr/0027-appliance-peer-https-json.md) records
accepted versioned HTTPS/JSON with mutual TLS and scoped peer authorization.
The [Arxwall/Nomvium DHCP boundary](../integrations/nomvium-dhcp.md) remains proposed
and unimplemented; Arxwall owns leases/reservations and Nomvium owns authorized
private DNS publication. Standalone operation, optional Aervium integration and
separate HA design remain explicit. This decision changes no existing M1 transport.
