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

## Transaction and service checks

Test canonical CLI output, DHCP exclusions and reservations, IPv6 prefix
allocation, scoped listeners and forwarding without fallback. Change one
observed fact after review and verify refusal before mutation. Exercise
superseded, expired and concurrent attempts, partial startup, blocked storage,
lost confirmation, failed restoration and restart with a pending journal.
A blocked staging path tests a write failure. Actual disk exhaustion remains
a separate native case.

Build the guest-only test binary from the repository root with the pinned Go
toolchain. The build tag excludes all privileged adapter code from normal
builds and CI runs.

```sh
GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh test -c \
  -tags gatewayfixture -trimpath -o "$work/gateway.test" ./internal/gatewaytxn
```

Use a disposable OpenBSD 8.0 amd64 overlay with serial recovery, no host
network and no existing dhcpd, unbound or rad. Verify the binary against its
source build. Supply two newly created Ethernet pairs, 48 to 49 and 50 to 51.
The peer ends belong in separate routing domains 49 and 51. Use the base
Unbound anchor in the guest. Require native parser success and verify live
interface addresses and local DNS answers. Run TestIsolatedGateway with
ARX_GATEWAY_FIXTURE set to disconnected-pairs. With ARX_GATEWAY_CLIENTS set
to yes, supply dhcpleased and slaacd for the peer ends. Verify the exact PF
rules remain unchanged. Shut down the VM and verify the parent disk digest.

The test verifier echoes the fresh challenge. The test shortens the second
window to 14 seconds. It exercises component rollback and service replacement.
The installed LAN verifier, DNSSEC chain, external forwarding under failure,
native lease renewal, PF coordination, delegation changes and reboot still
need independent evidence on an integrated candidate.
