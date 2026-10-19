# Arxwall and Nomvium DHCP facts boundary

Status: **Proposed requirements, 2026-10-19; unimplemented.** Owner: Cam.
The [HTTPS/JSON transport decision](../adr/0027-appliance-peer-https-json.md) is
accepted separately. Neither transport acceptance nor this proposal admits a new
M1 API or native mutation. Coordinate with Nomvium's `docs/integrations/dhcp.md`
and its M4 packet; Arxwall M3 owns network/DHCP behavior and M9 owns selected
integrations. Their scoped EDD/Test Design must agree before implementation.

## Ownership and authority

Arxwall owns DHCP scopes, reservations and lease allocation. Nomvium consumes
authorized facts and owns publication within its assigned private forward/reverse
DNS namespaces. Each product remains authoritative for its own configuration;
neither writes the other's files, database or native command interface.
Arxwall's permission to export a network scope does not grant DNS publication
authority outside Nomvium's separately configured namespace mapping.

Mutual TLS binds the enrolled peer; operation/resource authorization restricts
which facts it can obtain or submit. Source identity is not a claimed JSON name.
Keep the appliance identity separate from a source incarnation and snapshot
revision. Peer replacement, trust changes and namespace reassignment require an
explicit reviewed transition; a restart cannot silently inherit another source's
records. An untrusted DHCP hostname cannot change these bindings.

## Proposed reconciliation requirements

| ID | Required behavior before integration acceptance |
| --- | --- |
| PEER-DHCP-01 | Bounded, complete snapshots identify source incarnation/revision, observation time, stable lease identity, address family, network scope, validated name, lease state/expiry and provenance. Exact field encoding and limits belong to the coordinated EDD. |
| PEER-DHCP-02 | Preserve manual, reserved and dynamic provenance separately. Reservations have explicit authority/lifetime; absence from a dynamic snapshot never removes manual or reserved records. |
| PEER-DHCP-03 | Detect duplicate/replayed/out-of-order revisions, conflicting content for the same revision, producer restart, gaps and incomplete/oversized snapshots. A partial or failed read never authorizes mass deletion. |
| PEER-DHCP-04 | Optional events can accelerate reconciliation but cannot be the only source of truth. After a gap or incarnation change, require an authorized complete resync before new deltas; no broker or event wire schema is selected here. |
| PEER-DHCP-05 | Normalize and validate untrusted names, source subnet/VLAN scope and authorized forward/reverse namespace. Explicit collision rules protect infrastructure names, apexes, manual records and reservations; dynamic last-writer-wins is forbidden. |
| PEER-DHCP-06 | Lease renewal/release/expiry affects only the matching source-owned dynamic identity. IP reuse must not transfer old client identity/history/policy; overlapping network scopes remain distinct. |
| PEER-DHCP-07 | Nomvium publishes forward/reverse results with recorded desired, published and observed states, bounded reconciliation and explicit partial-publication recovery; no cross-product or cross-daemon atomicity claim. |
| PEER-DHCP-08 | TTL is capped by remaining accepted lease lifetime but does not remove authoritative data. An independent expiry/reconciliation owner must survive UI failure and handle restart and untrustworthy time conservatively. |
| PEER-DHCP-09 | Outage or trust failure stops admission of new facts, exposes degraded freshness and retains known dynamic facts only through accepted expiry. It neither deletes manual/reserved records nor widens firewall policy or silently switches DNS policy. |

No DNS name, reservation, DHCP event or discovered hostname authorizes WAN NAT,
firewall opening, reverse-proxy routing, certificate issuance or application
publication. Those effects require their own explicit operator intent and scoped
product contracts. DNS data may explain a device; it does not establish user or
application identity. IPv6/SLAAC addresses without leases remain a visible gap.

## Qualification still required

Use shared synthetic producer/consumer vectors for wrong peer/scope, manual and
reservation collisions, empty versus truncated snapshots, duplicate/conflicting
revisions, gaps/restarts, expired/reused leases, clock faults and partial DNS
publication. Test trust rotation/revocation/removal, bounded outage recovery and
independent operation while the peer or Aervium is absent. Then qualify exact
native DHCP facts and private DNS effects in disposable networks with teardown.
These are future acceptance requirements, not executed tests or a chosen API.

Routes, polling/event delivery, version compatibility, numeric limits, certificate
lifecycle and storage/recovery formats remain coordinated design work. No live
gateway, DNS service or active development branch is changed by this proposal.
