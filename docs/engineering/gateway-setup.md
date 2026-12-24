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
7. Check the zone cards, access table, NAT and remaining verification notes.
   **Download reviewed JSON** exports the last reviewed input. Review any
   edits again before downloading. Keep the file private because it describes
   your network. **Reset to defaults** discards the current page's edits.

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
