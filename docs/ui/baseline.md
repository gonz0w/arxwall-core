# BSD Classic firewall interface

Use the NAS/FWS BSD Classic direction: system sans-serif text, monospace technical
values, warm red branding, neutral surfaces, fine rules, restrained corners,
responsive layouts, light/dark appearances and visible keyboard focus. Labels
and icons reinforce status; color alone never encodes outcomes.

## Navigation and workflows

Top level: Overview, Networks, Access, VPN, Traffic, System. Keep host identity,
management mode and health visible. Group related controls by operator workflow.
Published service details bring destination, translation, access and health together.
A network detail shows interfaces, addressing, DHCP/DNS, routes and allowed peers.
Avoid mirrored vendor menu trees, hidden duplicated configuration and compulsory
wizards for expert operators. Advanced fields explain applicability/consequences.

## First setup

Provide a basic WAN/LAN/DMZ path with editable defaults for addressing, DHCP, DNS,
time and outbound NAT. Discover links, require role/VLAN assignment, detect subnet
conflicts, establish unique administrator access, then show the effective access
matrix and management recovery path before applying. Use the
[basic profile](../product/base-profile.md). Do not ask users to assemble plugins
or individual rules to get ordinary connectivity. Offer manual/expert setup and
the same validated CLI profile. Missing DMZ connectivity and WAN/IPv6 limitations
remain visible; do not claim that a disconnected template is active protection.

## Graphics and evidence

Overview shows enforcement health, effective exposure, uplink/tunnel health,
traffic trends and relevant changes. Access offers a network/service matrix with
source, destination and protocol direction. Traffic charts drill into available
connections and rule evidence. Show sample interval, time range, stale/partial
status, counter resets, sampling and lost log/flow records. Missing is not zero.
Per-service/app labels distinguish configured identity from inferred traffic names.

Server-generated SVG supports bounded charts with equivalent accessible data
summaries/tables. Avoid a mandatory client chart framework. Go renders full HTML
pages; local pinned HTMX progressively updates fragments. Forms/links work without
JavaScript. Necessary custom scripts must preserve focus, avoid refresh jumps and
respect reduced motion. Validate and authorize on the server.

## Change safety and comprehension

A review identifies affected networks/services, generated configuration, current
and candidate generation, management reachability, session impacts and rollback
deadline. Status distinguishes pending, applied-unconfirmed, confirmed and recovered.
Show why an action is unavailable without exposing secrets. M1 visibly states
read-only development operation and provides no mutation controls.

Accessibility targets WCAG 2.2 AA; keyboard, contrast, focus, screen-reader labels,
responsive overflow and no-JavaScript tests accompany automated checks.
