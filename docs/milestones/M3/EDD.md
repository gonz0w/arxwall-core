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

## Repeat admission and service recovery

OpenBSD neighbor discovery produces cloned as well as cached host entries.
In both capture paths, retain the expiring versus permanent distinction for
non-static link-layer neighbor hosts. Ignore the projected positive expiry
timestamp only. Keep the destination, interface, flags, priority and native
link-layer data in the context. A route change or movement between links
must still invalidate the review.

The guardian accepts only one handoff for a plan. When the LAN dispatcher
returns to idle without consuming a grant, retire the abandoned plan through
the original owner. Require proven child retirement and an empty slot
before returning idle. A completed activation already released its plan.
Preserve spent keys and refuse uncertain release.

The disposable fixture has one independently trusted service profile.
A separate OpenBSD process holds a single-writer lock and runs three
foreground daemons. A missing or changed selector invalidates the running
group. The pending record is written before the last listener check.
For the immediate next pending sequence in the same boot only, keep the
existing listeners until the watchdog arms, the record changes or ten
seconds elapse, whichever comes first. A failed read stops the group.
This hold never permits startup. The process signals and waits only for
children it started.
A settled record alone never authorizes startup. The existing Core identity
must verify the exact configuration against the idle installed guardian
before and after startup. Retry failed startup with backoff. Keep the
lease database outside the process lifetime. Do not feed the watchdog or
write PF, policy state, interface addresses or routes from this process.

This is eventual reconciliation on a disconnected guest. There is a polling
interval between PF transition and daemon shutdown. Only one service bundle
is provisioned. A different confirmed profile leaves the fixture stopped.
This does not provide an atomic production switch, process supervision
of the owner itself or general migration between service configurations.

## Offline service edits

Use the authenticated Gateway setup form to reopen a complete v1 draft.
Require a fresh Core review before download. Keep policy, credentials and
observation data out of this input. The CLI extracts only gateway_services
from a local service or managed-static policy. Accept replacements only
for the lease, pools, fixed entries, DNS mode and forwarders. Parse the
entire proposed policy again. Report changes before an operator proceeds
to the existing planning workflow. No new authority or daemon operation.

## Reopened draft comparison

Keep the original v1 JSON in the form. Check its schema and 8 KiB limit
on each submission. Allow up to 40 KiB for the URL-encoded setup form
including the comparison. Core reviews only the proposed fields. Display
changes in form order after successful review and omit the original from
the download. Retain no server-side copy and grant no authority to the
browser-supplied comparison.

## Static address edits

Use a separate explicit command for an existing managed-static policy.
Compare the masked IPv4 prefixes including prefix lengths on WAN, LAN and
DMZ. Revalidate the next hop against the proposed WAN host and subnet.
Leave DHCP and DNS edits available in the same candidate. Reject other
field changes, including port swaps and IPv6 renumbering. The installed
guardian still needs fresh observations and a registered policy revision.

## Optional interface name check

After a valid draft review, use the remaining request deadline for one
[interface page](../../contracts/management-v1.md) of up to 500 rows when
the operator requests it. Match WAN, LAN and a physical DMZ by exact
name. Require a complete ready page with consistent counts, unique names,
a current collection time and a running observer. Show the fact time and
link to that generation. Never infer cabling, link state or switch behavior.
Keep inventory out of the draft, policy, download and subsequent requests.

## Observed subnet comparison

Reuse the complete interface page from the optional name check. Compare
each supplied active IPv4 prefix against addresses on other interfaces.
Exclude the role's assigned device, including the generated VLAN device
for a tagged DMZ. Skip unknown DHCP WAN addresses. Mark unusable address
data as incomplete. Link the first overlap for each role to its editable
address and show the observed prefix, device and routing domain. The
comparison adds no requests, rewrites no inputs and grants no activation
authority. Routes, VPNs and lease discovery remain separate.

## Observed route comparison

Use a separate form action after Core validates the draft. Request one
cached routes page of at most 500 entries within the existing deadline.
Require routing table zero, a ready IPv4 section within 30 seconds, a
complete page and matching IPv4 row count. IPv6 availability is independent.
Use canonical IPv4 destinations excluding the default and the proposed
interface. Show the first overlap per role and the IPv4 fact time. Link
to that generation without substituting a newer one. Do not combine this
with an earlier interface observation or infer a VPN from an interface name.
This review neither refreshes Core nor changes the saved JSON.

## Delegated network comparison

Use the /64s returned by Core for the active zones inside a supplied
delegation. Require distinct aligned prefixes. Exclude each assigned
device, including the generated tagged DMZ device. Compare only those
allocations, leaving the rest of the delegation out of observed warnings.
Core still checks manually entered VPN and route prefixes against the
whole delegation. Keep the one-page limit and shared deadline. Check
each route family's state, count and fact time separately. Never infer
fresh IPv6 facts from IPv4 success. Leave IPv6 comparison off when no
delegation is supplied. No new discovery, activation or NAT behavior.

## Individual DHCP entries

Keep the three editor controls together in the authenticated draft form.
Accept one LAN or enabled DMZ edit per review. Check address syntax and
the existing 512-byte list limit. Convert the edit to the existing v1
fixed field before requesting Core review. Keep the full list editable
for corrections. Core decides scope, uniqueness, pool and DNS conflicts.
Reject editor controls on download. Store no draft or lease state.

## Resolver and listener review

Use the reviewed internal /64s and the compiler’s first-host convention
for IPv6 DNS and NTP endpoints. Display these only for a supplied
delegation. During interface review, compare each configured forwarder
with exact IPv4 addresses in the same current inventory, including aliases.
Report the first matching interface and routing domain per forwarder.
A match is advisory. Never infer forwarding behavior, make a DNS query,
add a request or put observation data in the download.

## DHCP assignment review

Group each active zone's validated v1 list for display without modifying
the original. During the existing interface check, compare reservation
addresses with the current inventory, including aliases. Show the first
matching interface and routing domain for each reservation and link to
its zone's editable list. Exclude bare addresses from this comparison.
No extra observation, address probe, lease lookup or policy change occurs.

## Dynamic DHCP address comparison

Reuse the current complete interface inventory and Core's remaining v1
pool spans for each active zone. Read each span as one IPv4 address or
an inclusive pair separated by an en dash. A malformed span makes the
zone comparison unavailable. Compare the observed host address before
masking it for subnet display. Show one example per affected zone with
the interface and routing domain. Never expand a range into addresses,
fetch leases or change the draft during comparison.

## Static next hop comparison

Compare the validated static IPv4 next hop with host addresses in the
existing interface review. Include the selected WAN interface even though
its subnet overlap is expected. Show the first exact match with a link
to the next hop field. Keep this advisory independent of route checks.
No additional requests, reachability probes or changes to v1 downloads.

## Compare WAN settings with default routes

Reuse the complete, current IPv4 rows accepted by the table 0 route review.
Keep defaults out of subnet overlap detection. Compare each default's port
and, for static WAN only, its numeric IPv4 next hop. Treat link identifiers
and unspecified addresses as unavailable next hops. Do not infer route
selection from order, change the draft or make additional requests.

## IPv6 default route comparison

Reuse the validated table 0 IPv6 observation independently of IPv4.
Show numeric next hops with scope and compare only the outgoing port.
The draft has no IPv6 upstream field. Count the mapped loopback reject
route in the OpenBSD 7.9 and Conformance fixtures without considering it
a forwarding path. Require the exact mapped /96, no destination zone,
lo0, ::1, priority 8 and UGR or UGRS flags. Other mapped routes still
make the comparison unavailable. No additional requests or draft changes.

## Tagged DMZ inventory

After validating the existing interface snapshot, compare the device name
Core derives from the tag with observed names. Show the routing domain of
an existing device. Only the LAN parent is a required physical port for a
tagged DMZ. The snapshot cannot establish VLAN membership, the current
parent or connectivity. Keep the comparison separate from validation and
out of v1 downloads. No additional requests.

## IPv4 host address comparison

Use the complete interface observation before masking host bits. For each
listed active role, compare the proposed address with every IPv4 alias on
that device. Prefer an exact address and prefix match. Otherwise show a
different prefix for the same host or report that the host was not observed.
Use the generated VLAN name for a tagged DMZ. Leave missing devices to
the port and VLAN review. Never infer a DHCP lease or copy observed data
into the draft. No additional requests.

## Delegated host address comparison

Reuse the proposed DNS and NTP address for each active internal /64.
Compare the host and prefix length with the selected interface's addresses,
including aliases. Use the generated device for a tagged DMZ. Link to the
delegation field and keep WAN outside this comparison. Use the same current
inventory and exact-match preference as IPv4. A match provides no evidence
of service health, advertisements or ISP delegation. Do not change the draft.

## LAN reconnection guidance

Compare the proposed LAN port, IPv4 host and masked network separately
after Core accepts the edited draft. For a port move include the proposed
DMZ tag only when the new configuration shares the LAN parent. An invalid
original address cannot establish a match. Derive all instructions from
the reviewed proposal. The original is only an offline comparison input.
Keep the guidance out of downloads and make no live management requests.

## Dynamic DHCP capacity

Parse each zone's reviewed v1 pool once for capacity and inventory
comparison. Sum inclusive IPv4 ranges and single addresses without
expanding ranges. Reject malformed, reversed, overlapping or unordered
spans for that zone. Never subtract fixed entries twice. No lease reads,
extra requests or changes to the exported draft.

## Restore a draft field

Place restore buttons after normal review actions in the editor so
implicit submission still reviews the form. Accept a single field name
from the exact v1 original, excluding version. Copy only that value into
the submitted draft and run the ordinary Core review. Keep comparison
controls through validation errors. Reject simultaneous DHCP entry edits
without applying either action. Do not retain server state or change
download fields. Restoring an input cannot authorize a live change.

## DMZ connection review

Compare the mode and its active inputs (physical interface or VLAN tag
and LAN parent) against the opened file. Show the reviewed destination
only after Core accepts the proposal. Leave LAN access guidance separate.
No switch discovery, live changes or new draft fields.

## Update one DHCP assignment

Use the selected zone and exact IPv4 address to identify one entry in
the draft list. Replace it in position with an exclusion or reservation.
Refuse missing or ambiguous matches and overlong results before mutation.
Keep the existing draft schema and Core validation of the complete edit.

## Compare opened assignments with proposed pools

Compare IPv4 addresses in each opened active zone's fixed list with the
same zone's reviewed dynamic spans. Ignore disabled DMZ settings and
deduplicate address matches. Report unavailable comparisons for missing
pool data when entries changed. Use no live queries or lease state.

## Compare reservation devices

Match a reviewed reservation with a single opened entry by zone and IP.
Compare six-byte MACs in canonical form. Omit ambiguous matches, inactive
zones and exclusions. Link changes to the editable list, independently of
pool reuse and inventory. Neither file establishes current device activity.

## DNS forwarder comparison

Compare distinct IPv4 forwarders by membership, preserving each list's
display order. Local resolution has no forwarders. Treat an unreadable
opened resolver list as unknown. Use only the submitted comparison and
Core-reviewed draft. No DNS queries or additional service calls.

## IPv6 delegation comparison

Compare parsed prefixes so equivalent spellings do not suggest a change.
Treat malformed opened prefixes as unknown. Display only Core-reviewed
zone prefixes with the existing IPv6 listener calculation. A removed
delegation has no proposed downstream advertisements. No route reads,
service changes or inferred history.

## Offline replacement field review

Classify differences against the opened file using the field rules of
Candidate.replaceGateway. Group DHCP and DNS separately from next-hop
and same-prefix IPv4 host edits. Treat all remaining edits as outside
both commands. Keep the complete draft downloadable. The CLI must still
check the actual base, profile and whole policy.

## Service-only preview

Offer a separate tab from the reviewed snapshot when both service and
other fields changed. Require an exact v1 original. Keep only the seven
service inputs from the snapshot and restore all other fields from the
opened file. Submit that combination to normal Core review. No automatic
download, server persistence or change to the offline replacement format.

## Managed static preview

Use the same field classification for scope guidance and preview.
For an opened static WAN, retain service edits, same-subnet IPv4 host
changes and next hop. Restore other fields from the opened draft.
Revalidate the result with Core and keep profile verification in the
offline CLI. No installed state is inferred from the file.

## Compare unknown DHCP WAN against routes and VPNs

Use the current complete interface review only. With DHCP and an empty
WAN address, compare each entered IPv4 network with all selected WAN
prefixes, including aliases. Show one masked example per affected prefix
with its interface and routing domain. No additional reads or lease claims.

## DNS forwarder route comparison

Use only the complete, current table 0 IPv4 observation already accepted
for route review. Match each reviewed forwarder independently, including
default routes, and retain every row tied at the longest prefix. Display
interface, priority and flags for inspection. Do not infer kernel selection, send
queries or alter forwarding policy.

## Network list editor

Use an explicit list operation and one aligned, non-default prefix.
Compare parsed prefixes so equivalent IPv6 spellings identify the same
entry. Refuse duplicates, ambiguous removal and oversized results before
changing the list. Reject simultaneous DHCP or restore actions and retain
pending inputs. Core reviews the complete v1 proposal as before.

## Cross-check routed and VPN prefixes

Compare the two Core-reviewed lists by prefix, including equal networks
and containment in either direction. For each distinct affected VPN
prefix, show one example, preferring an exact match. Use canonical
addresses and link both fields. No inventory or route reads are needed.

## WAN address scope

Use the host portion of the Core-reviewed WAN IPv4 prefix. Distinguish
private IPv4 addresses from shared space (100.64.0.0/10). Never classify
an unknown DHCP lease from inventory or treat other addresses as public.
Keep the guidance advisory and the draft unchanged.

## DMZ access comparison

For an active proposed DMZ, show both access choices on enablement
and only changed choices between active modes. Report proposed defaults
without assuming the opened policy was installed. Keep the full policy
authoritative. Do not infer reverse access or alter the proposal.

## Reservation move comparison

Match Core-reviewed reservations against unique canonical MACs in the
opened LAN and any previously enabled DMZ. Ignore ambiguous originals,
exclusions and inactive settings. Show both zone and address pairs in
review order. Never identify live devices or read leases.

## DHCP assignment comparison

Index each active opened zone by IPv4 address. Distinguish bare exclusions
from valid reservations and ignore ambiguous or malformed assignments.
Compare with the same reviewed zone. A change between these two types
keeps the address outside the dynamic pool. Link to the editable list
and show the reservation MAC without inferring live device state.

## Internal time service proposal for #50

**For review only.** BASE-11 requires internal-only time service.
The current compiler derives listener addresses and DHCP option 42. The
installed supervisor owns Unbound, dhcpd and rad. Its [current service
policy](../../contracts/policy-v1.md#gateway-service-profile) grants no
dedicated NTP exception. A draft describes desired addresses. It cannot
attest to listeners, reachability, synchronization or the option a client
has accepted.

### One appliance clock owner

Keep a single appliance-owned OpenNTPD instance. Provision its owner and
upstream policy explicitly during commissioning. The network supervisor
may request a listener set for an admitted generation. It must never start
a second time daemon, set the clock, adopt an unknown process or rewrite
the appliance's upstream configuration. Require a separately reviewed
OpenBSD 8.0 service transition mechanism before enabling this profile.
Keep the existing service untouched when ownership is uncertain.

Use only the confirmed appliance time-source policy. The compiler's
current pool name is unsuitable as implicit permission to contact a public
server. Keep upstream reachability and internal serving separate. Preserve
the existing clock and watchdog authority across listener changes.
Verify the real daemon's behavior during loss of synchronization. Keep
the M1 status observation separate from evidence of a usable client reply.

### Loss of synchronization

Proposed behavior for review. When the upstream reference is lost, keep
the selected internal addresses and DHCP option 42 stable while the same
verified owner and scoped listeners remain active. Option 42 identifies
an endpoint. It makes no claim about time quality. Show reference loss
and the freshness of the last observation. Once synchronization is lost,
mark time unavailable and require independent clients to reject the
response as unsynchronized or receive no usable response. Never claim
a healthy clock from a reachable socket. Require fresh synchronized status
and an independent valid reply before reporting recovery. If ownership
or binding is lost, withhold readiness and enter the recovery path below.
Keep the profile unavailable if the platform cannot meet these conditions.

### Bind service and policy together

Introduce an explicit profile with a reviewed migration. Preserve the
existing service and managed-static profile semantics and policy digests.
Derive the exact unicast addresses from the same admitted bundle as DHCP
and DNS. Include the assigned internal IPv4 addresses and the internal
router address on each selected delegated IPv6 prefix. Reject wildcard,
unowned, duplicate, stale, management and WAN bindings. Remove disabled
roles and withdrawn prefixes. Require a reviewed policy diff for UDP 123
limited to the matching internal interface, source network and local
destination. Do not grant transit, management or upstream access as a
side effect. Preserve one rule per readback label.

Bind the service request and acknowledgement to the exact guardian
selection, addresses, interface identities, policy digest and generation.
Independently verify the service owner, effective bindings and policy
readback before advertising availability. Verify the DHCP option value
against the selected IPv4 endpoint. Require client evidence separately.
Keep the configured, listening, reachable and synchronized states distinct.

### Failure and recovery

Preflight syntax, owner, address ownership and recovery inputs before
activation. Do not acknowledge a missing, stale or mismatched listener.
If activation fails, retain the existing guardian deadline and restore
the confirmed policy, addresses, listener set and DHCP options through
the same recovery transaction. Prevent access to retired bindings during
the transition. Require independent readback before releasing recovery.
When ownership or restoration is uncertain, preserve the interlock.
Reconcile the confirmed generation before service readiness on restart.
Report existing client leases separately since a rollback cannot retract
an option already delivered. Never treat an acknowledgement as operator
confirmation or permission to change the watchdog.

The Console review exposes the draft boundary without introducing any
service requests. See the [acceptance plan](TDD.md#internal-time-service-acceptance-proposal-for-50).
