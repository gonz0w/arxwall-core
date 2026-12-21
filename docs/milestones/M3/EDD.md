# Gateway draft design

The [setup requirements](PRD.md) share a deterministic Go validator in
Core. The CLI runs it over bounded standard input. The Console sends the
same fields over a fixed loopback backend operation. Keep drafts in the
form or in an operator-owned file. Do not retain drafts on the server.
The operation reads no native configuration and makes no DNS lookup.
The existing observation credential permits this local calculation only
in addition to its previous routes. The planning credential has no new scope.

Use numeric host addresses with prefix length. Reject shared untagged
networks and intersecting internal prefixes. A tagged DMZ needs the LAN
parent and an explicit tag. Flag missing hardware, WAN lease facts and
unverified switch connectivity. There is no automatic adoption or renumbering.
Derive internal lease options from each gateway. Exclude the gateway,
static hosts and reservations. Internal clients always use the gateway for
DNS and time. External forwarding is explicit with no fallback. A delegated
prefix must contain two distinct /64s for three zones. Preserve default
deny for unsolicited WAN and DMZ to LAN traffic. Translation does not
grant access. The review is a statement of intended policy only.

A later activation design must bind observed links, route tables, assignments,
leases, service readiness and PF to one recoverable transaction. Do not feed
this proposal to the PF-only apply path. See the [acceptance plan](TDD.md).

## Service generation and recovery component

The compiler consumes the original bounded input. Validation produces typed
DHCP spans and reservations alongside the original review. The compiler never
parses UI strings. A SHA-256 identity covers the canonical draft and generated
bundle, including access choices even when they yield identical service files.
The bundle has no executable commands. The owner must supply the DHCP interface
allowlist from the internal assignments and reject missing trust material.
The [OpenBSD service test](TDD.md) uses the base DNSSEC trust anchor.

The recovery owner supplies a private, exclusively controlled directory, current
topology and policy identities, available ports, tagged link proof if needed,
lease, delegation and complete route and VPN observations. The plan binds those
facts to the previous sequence, old and new bundle IDs and a random attempt.
Only the latest plan can be used, once, within five minutes. Verify the current
runtime and repeat admission before changing anything.

1. Serialize under an owner mutex and a nonblocking lock on the stable directory.
   Arm a 120-second admission deadline and persist the confirmed and pending
   records using a private file, file sync, rename and directory sync.
2. Reconcile the whole owned configuration and verify readback. Only then
   issue a fresh challenge to the independent verifier. The challenge binds
   a response to this attempt. The verifier owns authentication.
3. A timely approval can settle after the deadline. Verify runtime and network
   evidence again before persisting only the new confirmed generation.
4. On failure, cancellation or timeout restore and verify the prior generation
   under an independent context. Retain the recovery interlock on uncertain
   storage or restoration. On restart recompile from the confirmed input,
   verify its identity and reconcile before accepting reviews. A pending
   candidate never inherits a new deadline.

The native adapter is compiled exclusively into the OpenBSD fixture. The
fixture owns two internal pairs, with supplied WAN and delegation facts and a
test confirmation peer. Its baseline starts with fresh private storage. It
leaves appliance PF, WAN routing and the existing time service alone. No
installed supervisor or hardware watchdog consumes this component yet.
Replacing the controller, policy admission, generation migration, dynamic
lease retention and integrated WAN/PF recovery require separate qualification
before deployment. Neither the HTTP server nor the CLI imports the transaction
owner. A bare bundle or nonce grants no operating-system authority.

## Binding service inputs to the installed guardian

A separate [policy profile](../../contracts/policy-v1.md#gateway-service-profile)
takes a complete policy and checks its internal assignments against observed
addresses and routes. Reuse the existing compiler, review, live PF readback,
deadline and confirmed record. One label per direction and match avoids PF
expansion during readback. Permit initial DHCP and router solicitation before
the general source check. Limit these exceptions to the selected links.
Keep the gateway source guard first. Only the router sends advertisements.
No rule grants transit as a side effect of enabling a service.

The OpenBSD reader checks the existing planning identity, kernel peer
identity, exact authority frame, idle phase and confirmed policy digest.
Recompile from the same candidate. This is a point-in-time read. It grants
no lease on the selection. A root test fixture uses only independently
verified read-only inputs, with no concurrent writers, and compares the
selection before and after starting services. It neither loads PF nor takes
configuration from a pipe into a privileged daemon. The installed guardian
still owns only PF recovery. A production service supervisor must serialize
all changes, track generation identity and reconcile services on rollback
and reboot before enabling general deployment.
