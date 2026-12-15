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
