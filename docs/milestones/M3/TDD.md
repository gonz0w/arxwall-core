# Gateway acceptance plan

For the [draft](EDD.md), verify CLI and authenticated HTTP agreement, exact
field schemas, corrected full-page submissions, private WAN, missing or
overlapping networks, tagged and absent DMZ, reserved addresses, split
DHCP ranges, local resolver loops and insufficient delegated prefixes.
Any conflict suppresses the complete review. Verify both CSRF and backend
credentials. A successful preview must leave the active gateway untouched.

For later installed acceptance, record the signed revision, OpenBSD build,
errata, NICs, topology and packet observations from independent clients.

| Tests | Required isolated exercise |
| --- | --- |
| BASE-01,02,06 | Renew, rebind and expire LAN and DMZ leases through reboot. Verify scope, exclusions, reservations, service addresses and permitted egress. |
| BASE-03,04,05,09 | Test both directions and reply states with three interfaces, then a tagged DMZ. Remove tagging and verify refusal. Repeat behind a private WAN. |
| BASE-07,10 | Inject route and VPN overlaps, withdraw and renumber the delegation, check discovery and path MTU, prevent unintended IPv6 transit. |
| BASE-08,11,13 | Serve valid and invalid signed fixtures, interrupt forwarders, DNS, WAN and time independently. Verify no fallback and only the intended listeners. |
| BASE-12,14 | Use CLI and no-script Console. Interrupt each activation stage, fill storage, lose management, reboot and verify recovery of the complete prior configuration. |

Only the draft tests belong to this increment. Record installed evidence
separately before closing the [gateway gate](https://github.com/gonz0w/arxwall-core/issues/26).
