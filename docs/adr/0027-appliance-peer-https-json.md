# Appliance peer transport: HTTPS and JSON

Status: **Accepted transport decision, 2026-10-19.** Owner: Cam.
Decision source: the maintainer's chat direction, “Im fine with https/json for
the smaller appliance products.” This records that narrow choice, with mutual
TLS and scoped authorization as the peer security baseline. It does not approve
an endpoint, DHCP implementation, credential deployment or listener.

## Decision and boundary

Use explicitly versioned HTTPS/JSON contracts for optional appliance-to-appliance
management exchanges, beginning with the proposed Arxwall/Nomvium DHCP facts
boundary. Authenticate both peers with mutual TLS and authorize each operation
against the configured peer identity and permitted resource/network scope.
A valid certificate is not permission to enumerate every scope or publish names.
Reject an untrusted or changed peer identity, incompatible contract version and
out-of-scope request or response; no plaintext or unauthenticated fallback.

Arxwall and Nomvium remain standalone products. Aervium is an optional integration,
not an identity provider, broker or recovery dependency required to run either
appliance. No mandatory shared communication service, general message bus, gRPC
runtime or new package is selected. HA, replication, leader election and failover
are separate designs; mutual TLS does not establish shared ownership or HA.

This choice applies to the new remote peer boundary. It does not replace the
existing [M1 loopback management contract](0008-management-boundary.md), its local
authentication, or caller-verified native helper transports. Browsers remain
clients of their own product management/session boundary, not peer-certificate
holders. Console actions cannot bypass either product's authorization.

## Consequences and remaining design

The [DHCP requirements](../integrations/nomvium-dhcp.md) remain **Proposed and
unimplemented**. Nomvium M4 and the coordinated Arxwall network/integration design
must specify routes/methods, wire envelopes and version negotiation, caller and
resource identity binding, complete snapshot semantics and qualified errors.
They must also define certificate enrollment, custody, renewal, revocation and
replacement; authority removal and peer decommissioning; clocks/expiry; finite
request/response/storage/concurrency/deadline limits; and recovery/upgrade tests.
Certificate failure must be visible and must not grant grace authority implicitly.

No credentials, listeners, DNS updates, DHCP export or firewall changes are
created by this ADR. Transport acceptance supplies no performance, security or
native qualification result. Implement only after the coordinated scoped EDD
and Test Design are accepted; retain the normal appliance acceptance gates.
