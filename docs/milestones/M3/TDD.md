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

## Installed service check

Use two disposable OpenBSD 8.0 amd64 guests on three private Ethernet links.
Provide serial recovery, no host networking, a sealed em0 uplink on the
commissioned guest, the installed watchdog and separate management on em1.
Use the addresses in [the fixture](../../../tools/installed-gateway/policy.json).
Preassign both families on em2 and em3. Keep both forwarding switches off.
Use the normal signed package, current certificate and provisioned Core
identity. Exclude concurrent writers. This procedure assumes empty leases,
a base trust anchor and no existing DHCP server, Unbound or rad.

1. Independently compile the fixture's `gateway_services` with
   `arxwallctl gateway compile`. Put the exact decoded `dhcpd_conf`,
   `unbound_conf` and `rad_conf` strings in the corresponding `.conf` files
   beside `policy.json` and `check-services.sh`. Check the digests against
   trusted build inputs on read-only media mounted at `/mnt`.
2. Verify selected output is refused. Request an observed plan for the
   full policy. Use the authenticated LAN verifier at 192.0.2.1 from
   192.0.2.10 on peer em0. Inspect service labels, authorize the change
   and verify the pending record and watchdog. Confirm independently.
   Check the terminal record, idle watchdog and unchanged live PF digest
   across confirmation. A changed lease must fail selection.
3. Run `/bin/ksh /mnt/check-services.sh --isolated-em2-em3` on the
   commissioned guest. Verify native parsing, selection and PF readback.
   On any failure shut down and discard both overlays. These fixtures
   deliberately leave the services running for the client checks.
4. Connect peer em1 and em2 to gateway em2 and em3 respectively.
   Assign the peer MACs 52:54:00:00:48:05 and 52:54:00:00:48:06.
   Run the verified [peer exercise](../../../tools/installed-gateway/check-peer.sh)
   with `/bin/ksh check-peer.sh --isolated-em1-em2`. Check the received
   prefixes and DNS servers with `slaacctl show interface`, examine
   per-link PF counters and query each opposite gateway in both families.
   Require local answers and no cross-link answers.
5. Shut down the guests and verify parent digests. Test reboot and a second
   unconfirmed policy change separately, with the service fixture stopped.
   Compare the restored PF digest and selected configuration with the first
   confirmed revision. Record any admission failure separately from timeout.
   PF recovery alone cannot establish daemon or lease recovery.

## Repeated change and automatic recovery exercise

Use the same disconnected topology as the installed service check. Use a
fresh child image. Never install these tools on a live gateway. Build the
standalone test owner alongside the signed commissioned package.

```sh
sh tools/go.sh test -tags gatewayfixture ./tools/installed-gateway
GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 sh tools/go.sh build -trimpath \
  -tags gatewayfixture -o "$work/gateway-owner" ./tools/installed-gateway
```

Verify all inputs independently from read-only media before boot. In the
test child only, stage the binary (0500), check-services.sh, policy.json
and the three matching .conf files (0400) in a fresh root-owned 0700
`/etc/arxwall/gateway-lab`. Supply a root-only empty lease file at
`/var/db/arxwall-gateway-lab/leases` in a fresh 0700 directory. In the
disposable guest's rc.local start the owner after guardian boot admission.

```sh
/etc/arxwall/gateway-lab/gateway-owner --isolated-em2-em3 \
  </dev/null >/var/log/gateway-lab.log 2>&1 &
```

1. Require no daemon before selection. Confirm the service profile through
   the authenticated verifier. Observe automatic startup. Use a separate
   client in each routing domain to check real DHCP, SLAAC and local DNS.
2. Without flushing routes or restarting the appliance, request a fresh
   observed plan. Remove `gateway_services` and restore the original
   `openbsd-7.9-routed-static-v1` profile, preserving management. Check that
   review contains no service exceptions. Exercise withdrawal separately.
3. Apply without confirming. Require a distinct PF digest, a pending
   record, an armed watchdog and no test services. Do not change the
   deadline, issue a second apply or poll the intent listener during
   settlement. Require an in-process recovery terminal, idle watchdog,
   identical previous PF digest, fresh automatic startup and working
   clients. Run check-peer.sh with `--recheck-em1-em2` to keep the active
   addresses and repeat all DNS queries. A boot record alone cannot pass
   this case. Existing addresses alone cannot prove a fresh lease.
4. Stop both guests. Boot a child of the settled disk with a new client.
   Verify the boot record, PF digest, service files and client behavior
   without an operator starting services. Retain any admission or recovery
   failures separately. Verify parent digests after shutdown.

## Commissioned static network recovery

Use the [supervisor provisioning steps](../../../packaging/openbsd/README.md#static-network-supervisor)
on a disposable four-port guest with a sealed WAN, IPMI watchdog,
independent console and connected management, LAN and DMZ peers. Use a
signed commissioned package and retain the original disks offline. Keep
both forwarding sysctls off. Do not run the earlier fixture owner.

1. Start from the [service example](../../../tools/installed-gateway/policy.json).
   Use profile `openbsd-8.0-managed-static-v1`, static WAN
   `198.51.100.1/24`, next hop `198.51.100.2` and the example LAN and DMZ.
   Stage this as both the initial assignments and registered candidate A.
   Also register B with host number 3 on each IPv4 link, next hop
   `198.51.100.4` and a six-hour lease. Keep management, the delegation
   and allocation ranges unchanged.
2. Verify recovery-first boot, a settled baseline acknowledgement, no
   service children and no independent service owner. Review and apply A
   through the installed guardian. Check the matching pending selection
   and service listeners before confirming from a new authenticated LAN
   connection. Require a confirmation terminal, idle watchdog and client
   checks on both links. Save the PF digest, addresses, route, generated
   configuration digests and lease evidence.
3. Terminate a single owned foreground daemon on the disposable guest.
   Require automatic reaping and replacement without PF mutation, manual
   service restart or new authorization. Recheck clients.
4. Review and activate B. Require distinct loaded PF rules, all three
   replacement addresses, the new next hop and DHCP duration, working DNS
   at both new gateway addresses, matching pending readiness and an armed
   watchdog. Leave the change unconfirmed. Require a recovery terminal in
   the same boot, the complete A readback, matching acknowledgement, idle
   watchdog and successful peer checks. No second restore command is allowed.
5. Stop both guests. Boot a child of the recovered disk with a fresh
   client. Check the boot selection, addresses, route, service files, PF
   digest and both client links again. Compare parent disk digests after
   shutdown. A reboot alone cannot satisfy the live timeout case.

## Service edits (BASE-01, BASE-08, BASE-14)

Extract a gateway draft from the installed example, reopen it in Gateway
setup, correct a conflict and download it. Change the lease and resolver,
replace the service settings and check the exact differences. Restore the
original draft and require the original revision. Reject ambiguous input,
missing CSRF, unrelated profiles and changes to interface or access intent.

## Compare a reopened draft (BASE-14, #122)

Open a saved draft in Gateway setup with scripts disabled. Change the lease
and DNS mode, introduce an interface conflict and then correct it. Compare
the reviewed fields with the opened draft in form order. Check that restoring
the original values clears the changes. Download only the reviewed v1 JSON.
Reset to defaults to clear the comparison. A supplied draft cannot establish
which configuration is active. Browser and keyboard acceptance remain with
the Console walkthrough.

## Offline managed static change (BASE-12)

Prepare candidate B from the commissioned static network recovery example
above. Require all three address changes, the next hop and lease in the
review. Restore A and compare canonical policies. Refuse a service-only
base, changed port, changed subnet or prefix length, new delegation or
self-referential next hop. Keep the ordinary service edit address-free.

## Check draft interface names (BASE-07, BASE-14)

In Gateway setup with scripts disabled, check the proposed WAN, LAN and
physical DMZ against a single ready interface snapshot. Omit a port and
verify the operator can find and correct the affected field. For a tagged
DMZ require only the LAN parent as a physical port. Refuse conclusions from a stale, missing,
stopped or partial inventory. Review and download must still work without
inventory. Confirm no extra observation request for invalid input or ordinary
review. Keep browser and native checks separate.

## Observed IPv4 overlap warnings (BASE-07, BASE-14)

With a reviewed LAN and a tagged DMZ, check a ready inventory containing
the current LAN, its VLAN, a narrower prefix on a third interface and an
unrelated IPv6 address. Identify the overlap and routing domain, link to the
affected field and exclude the assigned interface. Check a broader network,
a disabled DMZ, unknown WAN lease and malformed or stale observations.
Preserve the download and leave the proposed addresses unchanged.

## Observed IPv4 route overlaps (BASE-07, BASE-14)

Review a LAN draft against a current table-zero snapshot with a default
route, a connected LAN route and a narrower route via a VPN interface.
Require the VPN destination, outgoing interface, address field link and
exact generation. Preserve the download. Exclude inactive roles and a
tagged DMZ's own VLAN. A stale or mismatched IPv4 count, another routing
table, pagination or observation failure must leave the comparison
unavailable. Ordinary edits and invalid drafts require no route request.

## Delegated IPv6 conflict review (BASE-07, BASE-10, BASE-14)

Review a delegated LAN and tagged DMZ against addresses and routes. Check
that the generated VLAN's own prefix, the default route and an unused
part of the delegation do not trigger warnings. Require a narrower route
and another port's address to link to the delegation. Make each route
family stale in turn and retain the other family's result and collection
time. Remove delegation and require IPv4-only comparison. No extra reads,
automatic changes or inferred transit support.

## Edit DHCP entries (BASE-06, BASE-14)

With scripts disabled, open an existing draft, add a LAN reservation and
a DMZ exclusion, then remove the LAN entry by address. Preserve unrelated
entries and pending edits. Check the reviewed ranges and downloaded v1
fields. Refuse an unknown action, duplicate controls, multiple addresses
in one input, disabled DMZ, missing removal target or oversized result.
Keep failed edits correctable with no stale download. Send duplicate MAC
and subnet conflicts to Core for the normal field review.

## DNS and time review (BASE-08, BASE-11, BASE-13)

Review a delegated LAN and DMZ with scripts disabled. Compare the displayed
IPv6 listeners with the compiled Unbound, NTP and router advertisement
addresses. In forwarding mode, include a local alias as the second upstream.
Require a field link, interface and routing domain for the exact match.
Do not flag a neighboring address or repeat the warning for stale inventory,
ordinary review or local DNS. Confirm that the download contains only the
draft. Check resolver loss and encrypted-DNS limitations in the walkthrough.

## DHCP assignment review (BASE-06, BASE-14)

Review mixed reservations and exclusions with scripts disabled. Distinguish
a reservation for a local interface alias from an exclusion protecting the
same address. Check that an inactive DMZ, stale inventory or a neighboring
address does not produce a reservation warning. Follow the warning to the
correct zone and verify the original lists survive download without any
observation data. Keep lease verification separate.

## Dynamic DHCP pool review (BASE-06, BASE-14)

With scripts disabled, review a LAN range containing a gateway alias at
each endpoint and in the middle. Include a single-address DMZ pool. Follow
each warning to its range, exclude the alias and repeat the comparison.
Check gaps, stale inventory and a malformed span. Keep download available.

## Static next hop review (BASE-07, BASE-09, BASE-14)

With scripts disabled, choose a static WAN next hop matching a secondary
address on the selected WAN port. Follow the warning to the field. Change
it to another host on the subnet and review again. Check missing warnings
for DHCP, stale and incomplete inventories. Confirm the download contains
the operator’s values and no observation data. Check forwarding separately.

## IPv4 default routes (BASE-07, BASE-09, BASE-14)

Review multiple defaults with scripts disabled. Check a matching route,
a different port and gateway, and a link identifier. Follow differences
to the proposed fields. Switch to DHCP and verify that only interfaces
are compared. Distinguish a current empty table from stale observations.
Keep draft download and non-default route overlap checks available.

## IPv6 default routes (BASE-07, BASE-10, BASE-14)

Review a delegated network with scripts disabled. Check a scoped gateway
on the WAN port and a second default on another port. Follow the WAN link.
Verify independent stale families and omit IPv6 without delegation.
Include the mapped loopback reject from the OpenBSD 7.9 route fixture and
the Conformance variant. Change the port, flags, prefix, scope, gateway,
priority or row count and check that the comparison becomes unavailable.

## Tagged DMZ review (BASE-07, BASE-09, BASE-14)

With scripts disabled, review a tagged DMZ whose virtual device is absent.
Check that it is separate from missing physical ports. Repeat with the
generated name present and check the routing domain and links to the tag
and parent. Omit this advice for a disabled DMZ and unavailable inventory.
Keep switch and isolation acceptance separate.

## Proposed IPv4 addresses (BASE-07, BASE-09, BASE-14)

With scripts disabled, compare an exact LAN alias, a tagged DMZ host with
a different prefix length and a proposed address absent from its port.
Follow each field link. Check WAN with and without a supplied DHCP address.
Verify that disabled zones and unavailable observations produce no host
comparison. Check management reachability separately.

## Delegated gateway addresses (BASE-07, BASE-10, BASE-14)

With scripts disabled, review a LAN alias matching the proposed IPv6
gateway and a tagged DMZ gateway with a different prefix length. Follow
the link to the delegation. Change to a physical DMZ with another host
in the same subnet and check that the proposed address is absent there.
Clear the delegation and verify that the IPv6 comparison disappears.
Keep route and interface reads separate and verify the request count.

## LAN reconnection (BASE-09, BASE-12, BASE-14)

Reopen a draft without scripts. Move the LAN port with a tagged DMZ and
follow the links to the port and tag. Test a gateway-only edit, prefix-only
edit and a move to a new network. Verify the proposed gateway and masked
network. Suppress guidance for invalid and service-only edits. Check the
v1 download contains only the edited draft. Verify live recovery separately.

## Dynamic DHCP capacity (BASE-01, BASE-06, BASE-14)

With scripts disabled, review a 100-address LAN pool with one exclusion
and a single-address DMZ pool. Expect 99 and 1 dynamic addresses and an
explicit statement that live leases are unknown. Verify a large range
across octets. A malformed or overlapping LAN range must leave its count
unavailable while retaining the DMZ count. Check pool conflict warnings
against the same spans.

## Restore one setting (BASE-14)

With scripts disabled, reopen a draft and change several fields. Restore
the lease duration with another port edit still in the form. Check that
the port survives, the comparison baseline stays intact and the lease
restore button disappears. Verify that an invalid port still suppresses
download. Reject missing originals, unknown fields and version changes.
A pending DHCP edit must survive refusal with the restore control intact.

## DMZ connection changes (BASE-14)

With scripts disabled, change only the VLAN tag, then only its LAN parent.
Check the proposed port and tag. Switch to a separate interface, move
that port and disable the DMZ. Verify that changes to inactive fields,
unrelated edits and invalid proposals produce no connection guidance.

## Update DHCP entries (BASE-01, BASE-06, BASE-14)

Without JavaScript, replace a LAN reservation's MAC, then clear it to
exclude that IP. Convert a DMZ exclusion to a reservation. Verify list
order, unrelated settings and the other zone. Missing, duplicate,
disabled-zone and oversized edits must preserve the draft for correction.

## DHCP address reuse (BASE-01, BASE-06, BASE-14)

Reopen a draft, remove reservations and exclusions, then review without
scripts. Check range boundaries, gaps, a single-address DMZ pool and
inactive settings. Confirm invalid ranges cannot imply a match and
new drafts without a baseline show no reuse claims.

## Reservation device changes (BASE-01, BASE-06, BASE-14)

Reopen and edit a reservation without JavaScript. Check both MACs,
the IP and field link. Verify that alternate MAC formatting, exclusions,
duplicates, invalid originals, inactive DMZ and unchanged entries do
not suggest a replacement. Verify restoration clears the notice.

## DNS forwarding changes (BASE-08, BASE-11, BASE-14)

Reopen a draft with scripts disabled. Replace one of two servers, reorder
them, switch to local resolution and enable forwarding from local mode.
Check that unchanged servers are omitted, malformed baselines yield no
inferred additions or removals and invalid proposals produce no guidance.

## IPv6 delegation changes (BASE-07, BASE-10, BASE-14)

Reopen a file and review adding, replacing and removing a delegation
without scripts. Check both proposed /64s and service addresses, client
renewal guidance, malformed originals, equivalent spellings, invalid
proposals and restoring the original field. Verify downloads remain available.

## Offline replacement scope (BASE-12, BASE-14)

With scripts disabled, reopen a draft and change DHCP and DNS, then a
host within the same IPv4 subnet and the upstream gateway. Check the
managed-profile caveat. Change a prefix length, subnet or interface and
check the linked fields. Restore the incompatible edit and verify the
summary updates. Keep download available for valid proposals.

## Service-only preview (BASE-12, BASE-14)

With scripts disabled, change network, DHCP and DNS fields. Preview the
service edits in a new tab. Verify that the opened network returns and
all seven service fields survive. Require a separate download after review.
Check that invalid combinations suppress download, and missing originals
or pending entry edits are refused. Keep the mixed draft in the first tab.

## Managed static preview (BASE-12, BASE-14)

With scripts off, mix a port move, a DMZ subnet change, a LAN host edit,
a next-hop change and a lease edit. Check that the new tab retains the
host, next hop and lease but restores the port and DMZ subnet. Require
a valid combination for download. Reject a missing or DHCP baseline
and a pending entry edit. Keep the managed-profile caveat visible.

## DHCP WAN overlaps (BASE-07, BASE-09, BASE-14)

With a blank DHCP WAN address, compare a route and VPN against primary
and alias uplink prefixes. Cover both containment directions, another
port, IPv6, malformed observations, stale inventory and a supplied WAN.
Keep download available and never fill the WAN address from inventory.

## DNS forwarder routes (BASE-08, BASE-11, BASE-14)

With scripts disabled, review two forwarders against overlapping IPv4
routes. Check longest-prefix ties, reject flags, default-only matches and
no match. Suppress the comparison for local resolution, stale or partial
data and other tables. Verify one route read per review and no DNS probes.

## Network list edits (BASE-07, BASE-09, BASE-14)

Without scripts, add an IPv4 route and remove an IPv6 VPN network using
an equivalent spelling. Verify unrelated edits survive. Reject host bits,
default routes, duplicates, unknown targets and ambiguous removals.
Check pending edits on combined actions and preserve the download schema.

## Routed and VPN overlaps (BASE-07, BASE-09, BASE-14)

Review an IPv4 supernet and IPv6 subnet against the other list. Check
exact matches with alternate spellings, duplicate suppression, adjacent
ranges and different families. Remove one conflict and review again.
Keep downloads available and suppress guidance on invalid proposals.

## WAN address scope (BASE-09, BASE-14)

Review private static and supplied DHCP addresses without scripts.
Check all three private ranges, the shared-space boundaries and adjacent
addresses. Confirm an unknown lease, a private next hop alone and invalid
proposals do not trigger the advice. Keep download available.

## DMZ access changes (BASE-02, BASE-03, BASE-05, BASE-14)

Reopen a disabled DMZ with stored LAN initiation and public web access.
Enable it and verify both permissions and field links appear. Change
one setting between active drafts and check both allow and deny cases.
Suppress the notice for disabled zones, port-only moves, restored
settings and invalid proposals. Keep reviewed downloads available.

## DHCP reservation moves (BASE-02, BASE-06, BASE-14)

With scripts off, move a LAN reservation within its subnet, then to a
tagged DMZ. Check both addresses and the destination link. Move a DMZ
reservation to LAN while disabling the DMZ. Check equivalent MAC formats,
unchanged addresses, ambiguous originals and disabled zones. Preserve
download for valid proposals and suppress the notice on invalid drafts.

## DHCP assignment changes (BASE-02, BASE-06, BASE-14)

Reopen a draft, reserve a LAN exclusion and clear a DMZ reservation MAC.
Review both directions, normalized device addresses, field links and JSON
download. Check that neither device replacement nor dynamic reuse appears.
Restore the LAN list and verify that disabled original zones, duplicate
addresses and malformed reservations cannot establish a conversion.

## Internal time service acceptance proposal for #50

For review only. Bind each result to the candidate, release, service
owner, topology, address set, policy and selected generation. Keep old
profile behavior and stored identities covered by regression tests.

1. Review a delegated two-zone draft in Gateway setup with forwarding
   DNS. Repeat with local DNS and IPv4 only. With scripts disabled, check
   that the page distinguishes proposals from client reachability. Preserve
   field links, resolver warnings, ordinary review and the draft-only
   download. No extra backend observation should occur. Record focus,
   zoom and spoken behavior separately with #139.
2. Compare generated DHCP options, NTP bindings and labelled policy to
   independently computed per-zone addresses. Exercise no delegation,
   withdrawn delegation, disabled DMZ and changed addresses. Reject
   stale identities, a second owner and conflicting bindings. Check that
   existing policy revisions remain unchanged.
3. Under separate authorization, use a disconnected OpenBSD 8.0 appliance
   fixture with an isolated time reference, distinct LAN and DMZ clients
   and independent WAN and management controls. Require exactly one clock
   owner. Record synchronized status and valid matching client exchanges
   on each selected address in both families. Verify no service on
   unselected interfaces, no transit change and no external fallback.
   Record DHCP option 42 on the wire and client use separately.
4. Isolate the time reference with the owner and bindings intact. Verify
   stable option 42, a visible reference-loss indication and accurate
   status freshness. On loss of synchronization require an unavailable
   status and no usable synchronized response. Restore the reference
   and verify both fresh status and a valid client response.
5. Exercise daemon exit,
   overlapping generations, failed activation, confirmation timeout and
   cold boot. Compare the effective policy, clock owner, listeners,
   client responses and DHCP options with the confirmed configuration.
   Reject an old acknowledgement and require the recovery interlock for
   uncertain restoration. Preserve issued lease behavior and all failures.

This does not qualify DNSSEC, private-zone behavior, upstream failure
handling or the wider BASE profile. Track those under the existing issues.
