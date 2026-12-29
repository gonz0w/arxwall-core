# Prepare a gateway draft

Use matching development builds of Core and Console or run the CLI
offline. The result describes your proposed network. It does not apply
rules, start services or set a recovery deadline.

## Console walkthrough

1. Sign in, open **Networks** and note the interface names. Choose
   **Gateway setup**. The initial values are examples, including the port names.
2. Set the WAN and LAN ports. If testing behind another router, keep DHCP
   and enter the leased address with its prefix if known. Add other route
   and VPN networks so the review can detect conflicts.
3. Select a separate DMZ port or a LAN VLAN with a switch tag you have
   configured. On a two-port device without tagging, select **No DMZ**.
   A draft cannot prove that the switch isolates your traffic.
4. Enter a gateway address with prefix for each active internal zone.
   Blank DHCP ranges select automatic pools. For a smaller custom range,
   use `192.168.50.100-192.168.50.150`. Exclude a static host with
   `192.168.50.110` or reserve it with `192.168.50.110=02:00:00:00:00:10`.
5. Keep local DNS validation or select external forwarding. For example,
   enter the static LAN address of a Pi-hole. Exclude it from the dynamic
   pool. Ensure it does not send queries back to this gateway. Clients
   still use their local gateway for DNS and time.
6. Review the firewall choices. Select **Review gateway draft**. Choose a
   highlighted field to fix a conflict. To try this, enter the LAN port as
   the physical DMZ port, then choose a distinct interface and review again.
   Choose **Review interfaces and subnets** to compare ports against
   Core’s cached inventory. Follow a **Not listed** entry to correct the
   name. Check the collection time and open the linked generation for details.
   Missing, stale or incomplete observations leave the comparison unavailable.
   For a tagged DMZ, check **Tagged DMZ interface**. Tag 20 on LAN port
   em1 proposes vlan20 on em1. If vlan20 already exists, verify its current
   parent, tag and routing domain. Follow **VLAN tag** or the parent name
   to correct the proposal. A new virtual device may be absent before setup.
   Verify switch tagging and isolation separately.
   In the address comparison for selected interfaces, check whether each
   proposed host address and prefix length matches the selected port.
   Follow the address link to correct a mismatch. A new address may be
   intentional. Plan how to reconnect before changing the LAN address.
   For DHCP, confirm the lease separately even when an address matches.
   With a blank WAN address, **Possible DHCP WAN overlap** links routed
   or VPN networks that overlap an IPv4 network observed on the WAN port.
   Check aliases and routing domains. The review leaves the WAN field
   blank because inventory alone cannot identify a lease.
   With an IPv6 delegation, compare the proposed LAN and DMZ gateway
   addresses with the addresses on their selected interfaces. Follow
   **LAN IPv6 address** or **DMZ IPv6 address** to review the delegation.
   Verify router advertisements and service availability separately.
   For static WAN, **Upstream gateway matches a local address** means
   the proposed next hop appears on the appliance, possibly as an alias.
   Check the routing domain and planned changes. Follow **Upstream gateway**
   to enter the upstream router’s address and repeat the interface review.
   This comparison cannot verify that the router is reachable.
   If an IPv4 network overlaps an address on another port, follow the
   warning to the proposed address. Check the routing domain and planned
   assignments before changing it. The page shows one example per affected
   network.
   Choose **Review routes** for a separate check against cached
   destinations in routing table 0. Follow the generation link to inspect
   the routes. Under **IPv4 default routes**, compare each port with the
   proposed WAN. For static WAN, check the upstream address too. Follow
   the field links to correct unintended differences. A backup route can
   differ by design. Verify the active path and connectivity separately.
   The subnet overlap check skips defaults and routes through the proposed
   interface. Check same-interface routes, VPNs and unknown WAN leases
   separately. Each review uses its own observation and collection time.
   With a delegation, both checks include the LAN and optional DMZ IPv6
   /64s. Under **IPv6 default routes**, check each outgoing interface
   against the proposed WAN. A link-local gateway can include the interface
   after a percent sign. The static upstream gateway field applies only
   to IPv4. If no IPv6 default appears, check the uplink and router
   advertisements before relying on IPv6 connectivity.
   Follow an IPv6 warning to **IPv6 delegation**. Check the time
   shown for each route family. A missing family leaves its overlaps
   unknown. Unused delegation space is outside this comparison. Verify ISP
   delegation and IPv6 connectivity independently.
   You can still review and save a draft. Verify cables and VLANs separately.
7. Check the zone cards, access table, NAT and remaining verification notes.
   **Download reviewed JSON** exports the last reviewed input. Review any
   edits again before downloading. Keep the file private because it describes
   your network. **Reset to defaults** discards the current page's edits.

## Check for upstream IPv4 translation

A **Private WAN address** is common when testing behind another router.
If both gateways translate IPv4 addresses, check both for dependencies
on incoming connections. For a **Shared WAN address** in `100.64.0.0/10`,
ask the provider whether it uses carrier-grade NAT. Neither message
establishes the upstream configuration. With DHCP, verify the current
lease separately. A blank WAN address leaves its scope unknown.

## Review DNS and time services

Check each zone’s IPv4 gateway and, with a delegation, its IPv6 DNS and
NTP listeners. The proposed IPv6 address is the first host of that zone’s
/64. For example, `2001:db8:10:1::/64` uses `2001:db8:10:1::1`.
The review describes proposed settings. It cannot establish service health.

For external DNS, choose **Review interfaces and subnets**. A **Possible
DNS forwarding loop** warning means a forwarder matches an observed local
address. Follow the link to the DNS forwarders and verify the interface,
routing domain and planned assignments. Check the upstream configuration
independently. An indirect loop can exist even without an address match.

Choose **Review routes** to see **DNS forwarder route matches**. For
each upstream, inspect all rows tied at the most specific matching IPv4
prefix in table 0. A default-only match may be intentional. Check route
flags, priorities and any reject routes in the linked generation before
relying on that path. Verify DNS service separately.

After opening a draft, **Review DNS forwarding changes** lists servers
added to or removed from the proposal. Reordering the same servers does
not change membership. Before retiring a server or switching to local
resolution, check whether clients depend on its filtering or private
names. The comparison does not query either server.

If all forwarders fail, uncached lookups may fail. The gateway does not
silently switch to another resolver. Advertising gateway DNS does not
prevent clients from using encrypted DNS.

## Change one routed or VPN network

Choose **Change one routed or VPN network**, select a list action and
enter a network prefix such as `10.20.0.0/16` or `2001:db8:20::/48`.
Choose **Review gateway draft**. Check the updated list and correct any
overlap before download. Remove an entry using the same network and
prefix length. Finish this edit before changing a DHCP entry.
These lists help detect conflicts. They do not install routes or VPNs.

**Routed and VPN networks overlap** links both entries when the same
destination appears in both lists or one prefix contains the other.
For example, a routed `10.0.0.0/8` contains a VPN `10.20.0.0/16`.
Check that the more specific path is intentional. The review shows
one example per affected VPN network and leaves download available.

## Change one DHCP entry

1. In **Change one DHCP entry**, select **Add to LAN** or **Add to DMZ**.
   Enter a host address in the selected network. Leave the MAC field empty
   for a static exclusion or enter the device MAC for a reservation.
2. Choose **Review gateway draft**. Check the selected zone’s exclusions,
   reservations and remaining dynamic ranges. For example, reserving
   `192.168.50.110` in the default LAN splits the pool into addresses
   100–109 and 111–199. The entry moves into the zone’s editable list.
   Follow any field error to correct that list before downloading.
3. To change the device, select **Update on LAN** or **Update on DMZ**.
   Enter the existing IP and the replacement MAC. Leave the MAC blank to
   convert a reservation to an exclusion. Review the draft again. Either
   way the address stays out of the dynamic pool. Check that the previous
   device has stopped using it before deploying a replacement.
4. To undo the entry, select **Remove from LAN** or **Remove from DMZ**.
   Enter just the IPv4 address and review again. Check that other entries
   remain in the list. Removing an exclusion can return the address to
   the dynamic pool. Verify the device has stopped using it before deployment.

**Review DHCP reservation moves** shows where a reserved MAC address
moves within a zone or between LAN and DMZ. Follow the new address to
check the destination list. Verify the device connection and zone access,
plan a lease renewal and check DNS records and rules for the old IP.

In a reopened draft, **Review DHCP exclusions and reservations** shows
when an address changes between the two. Before reserving an excluded
address, check for a device configured to use it manually. If you remove
the MAC, plan how that device will get an address. Follow the IP link
to correct the list or restore the opened value.

**Check reservation device changes** shows the old and proposed MAC
addresses when a reservation keeps its IP in the same zone. Check both
devices before deployment. Follow the IP link to correct the list.

After reopening a draft, **Check DHCP address reuse** lists addresses
from the opened reservations or exclusions now inside the same zone’s
proposed dynamic ranges. Follow the address link to restore an exclusion
if a device still uses it. Check live leases separately.

Check **DHCP capacity** in each zone. A pool from 192.168.50.100 to
192.168.50.199 contains 100 addresses. Excluding 192.168.50.110 leaves
99 for dynamic assignment. A reservation inside that range also takes
its address out of the dynamic pool. Check active leases separately to
find out how many addresses are free now.

Check **Reservations** for IP-to-MAC assignments and **Exclusions** for
addresses withheld from the dynamic pool. Choose **Review interfaces and
subnets** to compare reservations with observed gateway addresses. A
**Possible DHCP address conflict** warning links to the affected zone.
Check the interface and routing domain before changing the reservation.
An exclusion can intentionally protect a local address. This check cannot
detect a conflicting lease or address on another device.

If you see **Gateway address in a dynamic DHCP pool**, check whether
the listed address will still belong to the gateway in that routing domain.
If so, follow the DHCP range link to adjust the pool or add the address
as an exclusion with the MAC field blank. Choose **Review interfaces and
subnets** again. The review shows one example per zone, so repeat until
you have checked every warning.

The downloaded draft keeps the same v1 format. Editing it cannot revoke a
lease or change a running DHCP service.

## CLI walkthrough

From the repository root with pinned tools installed, use a fresh private
directory for the binary and draft.

```sh
umask 077
work=$(mktemp -d) || exit 1
sh tools/go.sh build -o "$work/arxwallctl" ./cmd/arxwallctl
"$work/arxwallctl" gateway defaults > "$work/draft.json"
"$work/arxwallctl" gateway review < "$work/draft.json"
```

Edit the draft or use a Console download as input to the last command.
Review prints the [versioned report](../contracts/gateway-review-v1.md).
Exit 0 means the supplied values passed the draft checks. Exit 1 means
field conflicts or an I/O failure. Exit 2 means invalid syntax or arguments.
Fix the reported fields and rerun review. No Core credentials are needed
for offline use. There is no apply command for this format.

## Edit DHCP and DNS in an existing policy

Use an existing OpenBSD 8.0 gateway-services or managed-static policy.
Start with the disconnected example below to practice. Use the private
directory and CLI from the preceding steps.

```sh
ctl="$work/arxwallctl"
base=tools/installed-gateway/policy.json
"$ctl" draft gateway-export < "$base" > "$work/original.json"
```

In **Networks → Gateway setup**, expand **Open a saved draft**. Paste
the contents of `original.json` and choose **Open and review draft**.
Keep the full policy and credentials out of this form. Opening replaces
unsaved edits. If Core reports a conflict, follow the field link and
review the corrected values.

Choose **Edit draft**, change **Lease duration in hours** from 12 to 24,
then choose **Review gateway draft**. Under **Changes since opening this
draft**, verify that the lease changed from 12 to 24 and no other field
changed. The comparison uses the draft you supplied. It cannot tell you
which settings are live. **Reset to defaults** clears the comparison.

To undo one edit, follow **Restore one setting** and choose the button
for the changed field. For example, **Restore Lease duration in hours**
returns the lease to 12 in this example. The other edits stay in the form.
Finish or clear any pending DHCP entry first. Correct any conflicts that
appear after restoring a value. To continue this walkthrough, set the
lease back to 24 and review the draft again.

When a LAN port, address or prefix changes, **Plan LAN reconnection**
links to the affected fields. Check the switch port and any shared DMZ
tag. For a new gateway, review static client settings. For a new subnet,
plan DHCP renewal and check static addresses. Verify the management and
recovery paths in the full policy before deployment. The service-only
replacement below cannot move the LAN. Reopen the original draft to
discard unintended edits.

**Plan IPv6 delegation changes** lists the proposed /64 and gateway
for each zone when you add or replace a delegation. Verify ISP routing,
router advertisements and client addressing. Check DNS records, static
addresses and firewall rules before retiring a prefix. If removing the
delegation, verify IPv4 access to required services. Saving the file
does not change active advertisements.

When the DMZ connection changes, **Plan the DMZ connection** shows
which separate port or shared LAN port and VLAN tag to check on the
switch. If disabling the DMZ, plan how to relocate its hosts and review
their access rules first. The draft cannot verify switch settings.

When enabling a DMZ, **Review DMZ access changes** shows both saved
access choices, even if you changed only the connection. For an existing
DMZ it highlights changed choices. Check LAN initiation and public web
access separately. The full policy controls deployed access.

Check **Offline replacement scope** before downloading. For this
service-only workflow, restore any listed network edits. A same-subnet
host change or next-hop edit requires the managed static workflow below.
Neither replacement command changes interfaces or subnet boundaries.
The comparison cannot verify which policy the opened file came from.

If the review includes service and network edits, choose **Preview DHCP
and DNS edits on the opened network in a new tab**. The new tab keeps
the opened network and checks the reviewed DHCP and DNS settings against
it. Correct any conflicts there before downloading. The original tab
keeps the mixed proposal. Review any unsent edits before starting a preview.

Choose **Download reviewed JSON**.
Save the download as `edited.json` in the private directory. You can also
edit a copy of the original JSON offline. Use a new output file each time.

```sh
"$ctl" gateway review < "$work/edited.json" &&
cat "$base" "$work/edited.json" | "$ctl" draft gateway-replace > "$work/proposed.json" &&
cat "$base" "$work/proposed.json" | "$ctl" draft review
```

Look for `lease  Before "12"  After "24"`. Check every other difference
before using the proposal. The replacement takes **all** DHCP and DNS
settings, including both pools, fixed entries, lease duration, resolver
mode and forwarders. Start from the intended base to avoid overwriting
another edit. All other draft fields must match. If replacement fails,
discard the output and export again from the correct policy.

The full policy still owns access, translation and management. This
offline edit grants no permission to deploy. Discard the proposal to
keep the original, or repeat the replacement with the original draft.

## Prepare a static address change

Use this workflow only with an existing `openbsd-8.0-managed-static-v1`
policy. The service-only example above cannot manage addresses.

1. Set `base` to the managed policy file. Run the export step again and
   open the draft in Gateway setup.
2. Change the IPv4 host addresses inside their original subnets. Keep
   the same ports, prefix lengths, delegation and management network.
   Set the upstream gateway to another usable host on the WAN subnet.
3. Review DHCP ranges, reserved hosts and DNS dependencies against the
   new addresses. If the opened static draft also has changes outside
   both commands, choose **Preview managed static and service edits in
   a new tab**. Check which addresses remain. The preview restores the
   original ports and subnet boundaries, and keeps DHCP and DNS edits.
   Resolve any errors before downloading the reviewed draft as `static.json`.

```sh
cat "$base" "$work/static.json" | "$ctl" draft gateway-static > "$work/next.json" &&
cat "$base" "$work/next.json" | "$ctl" draft review
```

For the [commissioned example](../milestones/M3/TDD.md#commissioned-static-network-recovery),
check for host 3 on all three links, next hop `198.51.100.4` and a six-hour
lease. This step cannot detect another device already using an address.
It changes no live link, route or service. The installed owner must verify
the topology and recovery path separately.

## Inspect the OpenBSD configuration

Use the same reviewed JSON with the CLI to inspect exactly which configuration
a gateway transaction would use. The output includes local addresses, resolver
choices and hardware addresses. Store it in the private directory above.

```sh
"$work/arxwallctl" gateway compile < "$work/draft.json" > "$work/bundle.json"
```

Check the WAN assignment, next hop and internal interface list. For a tagged DMZ
verify the parent and the generated VLAN name. The DHCP file contains separate
ranges around exclusions and reservations. Only the internal interfaces belong
on the DHCP daemon's argument list. Unbound listens on the gateway addresses.
Forwarding uses the selected upstreams with recursion fallback disabled.
With a delegation, each internal zone gets a /64, its first host as gateway
and DNS address, and an explicit router advertisement. With no delegation
the advertisement file is empty and the daemon must remain stopped.

The bundle is an inspection artifact. Its ID changes with the input and
generated configuration. Keep the original draft for edits. Do not copy
individual files into a running gateway. The [recovery component](../milestones/M3/EDD.md)
still needs an installed owner that coordinates PF, WAN, clients and services.
The CLI and Console have no privileged gateway operation.

## Inspect the confirmed selection in a disconnected lab

The [installed service profile](../contracts/policy-v1.md#gateway-service-profile)
adds explicit service exceptions to an ordinary guardian review. This requires a
complete policy with preassigned interfaces. A Console draft alone cannot be
submitted. Check both the service data and PF output before authorizing a
test. See the [test procedure](../milestones/M3/TDD.md#installed-service-check).

On a commissioned OpenBSD 8.0 amd64 test guest, the existing Core identity can
compare a proposed policy file against the installed guardian. For example,
from the guest's root recovery console, with verified test media mounted
read-only at `/mnt`, run

```sh
chroot -u _arxcore -g _arxcore / /usr/local/bin/arxwallctl gateway selected bundle </mnt/policy.json
```

Use `dhcpd`, `unbound` or `rad` in place of `bundle` for one generated file.
A pending change, unavailable identity, different policy or disabled service
must yield no configuration. Treat any failed command as an unavailable
selection. Successful output describes the confirmed policy at the instant
of the check. It cannot establish daemon health. Do not pipe it into a
privileged process or install the test fixtures as startup scripts.
