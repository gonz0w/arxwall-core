# Typed policy v1 proposal

Status: **Proposed; no implemented endpoint/compiler or compatibility promise.**
Date: 2026-10-16. Tracks Core #44. [M2 packet](../milestones/M2/README.md),
[ownership ADR](../adr/0025-typed-policy-ownership.md),
[plan contract](change-plans-v1.md). Existing M1 contracts are unchanged.

## Model and validation

A policy is a UTF-8 JSON object with exactly these required keys. Unknown keys,
duplicate keys at any depth, null substitutions, malformed UTF-8/lone surrogate
escapes, oversized input and numeric overflow are rejected. Never normalize
invalid text into a different accepted identifier. The decoded body is at most
256 KiB; IDs are ASCII `[a-z][a-z0-9-]{0,31}`, unique within their object class.
All references resolve within the same policy. Display names are 1–128 UTF-8 bytes,
with no C0/C1 controls or U+202A–U+202E/U+2066–U+2069 bidi controls; they never
enter native syntax. Review always shows the stable ID beside a display name. No hostname, macro,
file/include, anchor selector, shell text or arbitrary PF option is accepted.

| Field | Type and meaning |
|---|---|
| `version` | Integer 1 |
| `profile` | Exact `openbsd-7.9-routed-static-v1` |
| `zones` | 1–16 Zone objects |
| `services` | 0–256 Service objects |
| `rules` | 0–512 Access objects; array order is semantic first-match priority |
| `translations` | 0–128 Translation objects |
| `management_path` | One ManagementPath object; proof transport must be separately reviewed/qualified |

Zone: exactly `id`, `name`, `scope`, `interfaces`, `networks`. `scope` is
`local` or `transit`; the first profile permits at most one transit zone. `interfaces` is a nonempty
set of literal existing interface names (at most 64 across the policy), each
1–15 ASCII letters/digits/underscore, first character a letter. Reject interface
groups, modifiers and duplicate cross-zone assignment. `networks` is 1–64 unique
canonical numeric IPv4/IPv6 CIDRs; no mapped IPv6, zone suffix, host bits, ambiguous
spelling or overlapping distinct zones. The native planner binds name/index/
routing-domain/addresses; an interface name alone proves no stable identity.
A transit zone identifies a bound traffic interface; its connected prefixes are
not every possible remote source. Local endpoint CIDRs must be contained in
their zone networks. Transit endpoints may use explicit remote prefixes or `/0`,
but compilation excludes local/protected zone prefixes and gateway-local
addresses from transit destinations and rejects spoofed local sources entering
through transit. Numeric routing/egress correspondence must be independently
validated; a user-chosen name such as “WAN” supplies no semantics.

Service: exactly `id`, `name`, `protocol`, `ports`, `icmp_types`.
`protocol` is `tcp`, `udp`, `icmp` or `icmp6`. TCP/UDP require 1–32 sorted,
disjoint port-range objects `{first,last}` with integer 1 <= first <= last <=
65535 and an empty `icmp_types`. ICMP families require empty ports and 1–32
unique sorted integer type values 0–255. Protocol-family compatibility is checked
at each use. Native defaults/control traffic use a separate fixed compiler
profile; user ICMP selections cannot remove required qualified control behavior.
The maintainer adopted stock-PF state/control semantics on 2026-10-20. A closed
pre-state related-error type/code policy, explicit fragmented-ND prohibition and
complete MLD header validation are deferred in Core #97, not implied guarantees.
State-associated errors may pass before ordinary access rules; IPv4 redirects
and source-quench differ from IPv6 redirects. See the
[baseline and limits](../milestones/M2/filter-preview-enforcement-gap.md).

Access: exactly `id`, `name`, `enabled`, `action`, `family`, `source`,
`destination`, `service_id`, `log`. Boolean fields are actual JSON booleans;
`action` is `allow` or `deny`, `family` is `ipv4` or `ipv6`, `log` is `none` or
`bounded`. Source/destination are `{zone_id,cidrs}` with a resolved zone and
1–64 unique canonical CIDRs of the stated family. An explicit `/0` means any
address on that zone's traffic path, not global access. Gateway-local management
is represented only by ManagementPath plus fixed control rules, not an invented
zone or a broad inter-zone rule. Native path/reachability ambiguity refuses a plan.
Fresh access rules match the tuple at the documented post-destination-translation access stage;
original tuples remain explicit in linked publication objects and exposure review.
Disabled rules remain in identity but generate no permission. Missing fresh
access match denies; existing state and related errors follow stock PF processing.
No implicit LAN-to-DMZ or outbound permission is inserted by the generic model.
M3's base profile will generate its own visible explicit access intent.

Translation is one of these exact object shapes:

- Source NAT: `{id,kind,source_zone_id,source_cidrs,egress_zone_id,translated_address}`;
  `kind` is `source-nat-ipv4`, source CIDRs are within the source zone, and the
  single canonical translated IPv4 address belongs to the pinned static egress
  interface. Translation supplies no allow rule.
- Publication: `{id,kind,ingress_zone_id,external_address,external_port,protocol,
  target_zone_id,target_address,target_port,access_rule_id}`; `kind` is
  `publish-ipv4`, protocol is TCP/UDP, ports are integers 1–65535, external address
  is a pinned gateway IPv4 address on the ingress zone, and target address belongs
  to the target zone. The referenced enabled IPv4 allow rule must exactly name
  the ingress/target zones, target host `/32`, matching protocol and single target
  port. Its source CIDRs are the publication's explicit allowed sources. Reject
  missing/mismatched linkage, conflicting public tuples and management/listener
  overlap. A broad rule cannot accidentally authorize a narrower-looking wizard.

ManagementPath: exactly `zone_id`, `family`, `source_cidrs`, `destination_address`,
`destination_port`, `transport_profile`. Pin one existing gateway address and
source scope; exclude gateway-local origins from remote proof. The sole proposed
transport-profile name is `fresh-authenticated-path-v1`: it is a required semantic
capability, **not an implemented verifier**. The scoped filter-preview direction
adopted on 2026-10-20 selects direct trusted-LAN HTTPS/TCP with TLS 1.3 and fresh
administrator authentication on a new postactivation connection. Native verifier,
trusted ingress/path corroboration and recovery authority remain Core #45 gates.
Plan creation may report preview, but must mark activation unavailable until the
separate native verifier decision is reviewed and qualified. M1's loopback API or
forwarded headers cannot satisfy it. No automatic management bypass is generated.

Disallow translation cycles, family mismatch, NAT64/binat, hairpin/reflection,
dynamic interface addresses, recursive object groups and arbitrary priorities.
M2 compiler review must define exact lowering/normalization/control profiles and
prove native rule/state/NAT ordering; this wire proposal does not supply a tested
PF ruleset. Unknown effects are a refusal, not an empty exposure list.

## Canonical identity

Normalize only declared set-like arrays: zones/services/translations by ID;
interface/CIDR lists by bytewise canonical string; service ranges by `(first,last)`;
ICMP types numerically. Reject duplicates rather than silently discard them.
Preserve access-rule order. Do not reorder overlapping intent to guess priority.
Do not alter Unicode display text or native address values after validation.

Serialize the validated normalized document with
[RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785). All member names are fixed
ASCII; all numeric fields are bounded integers, with no floats/exponents/negative
zero in accepted input. Canonicalization preserves strings and deterministic
member ordering; it is not a license to repair duplicate keys or invalid Unicode.
No third-party runtime library is selected. A future first-party restricted encoder
needs independent cross-language vectors before compiler implementation claims.

The revision is `sha256:` plus lower-case SHA-256 hex of UTF-8 bytes
`arxwall-policy-v1\n` followed by that canonical JSON, with no trailing newline.
Display names participate. Compiler version/profile and emitted PF artifact hash
are separate plan bindings, never silently mixed into the policy digest. Policy
hash equality does not prove the authority sequence, current native state or safety.

[Synthetic proposal examples](examples/policy-v1-proposed.json) illustrate the
shape. They are not valid activation grants, running interface assignments,
compiled/native vectors or evidence that the verifier/compiler exists.

## Gateway service profile

The explicit experimental profile `openbsd-8.0-gateway-services-v1` requires
one additional member, `gateway_services`, containing the full
[gateway draft](gateway-review-v1.md). The original profile continues to
reject that member. The policy revision covers the entire draft. The
change review includes its before and after values on change. The compiler
review includes the selected draft. See the
[disconnected example](../../tools/installed-gateway/policy.json).

Require the WAN interface in the transit zone. Use local zone IDs
`gateway-lan` and, when present, `gateway-dmz`. Require matching physical
interfaces, networks, attached routes and observed gateway addresses, with
one link-local address for each configured IPv6 link. The management zone
must be separate. Reject tagged DMZs, draft routes, VPNs and draft access
grants. The enclosing policy controls transit and publication. An uplink
setting in this profile never changes addresses or routes.

The generated PF exceptions cover DHCPv4 requests, replies and address
probes, local TCP and UDP DNS and, on delegated links, IPv6 solicitations
and advertisements. Neighbor discovery remains separately scoped. The
reader checks the supplied policy against the confirmed revision. Output
from this reader is informational and cannot authorize a service change.

## Managed static gateway

The opt-in `openbsd-8.0-managed-static-v1` profile retains the service
policy format and adds ownership of a static IPv4 address on each of three
preassigned interfaces and the existing IPv4 default route. Require
separate management, a physical DMZ and fixed delegated IPv6 prefixes. The
observed compiler checks the live preimage before projecting a single host
number within each existing connected prefix. No additional alias, change
of prefix or change of interface is implied. The protected observation,
policy revision, reviewed outputs and original activation grant remain
bound by the guardian.

The commissioned guardian admits this profile only with the root registry
described in [package setup](../../packaging/openbsd/README.md#static-network-supervisor).
While enabled it refuses other profiles. The guardian publishes a volatile
192-byte request in its private network runtime directory. Bytes 0–159
are the exact V2 selector. Bytes 160–191 hold the raw policy revision from
the armed candidate for P or the installed revision for B and T. The
supervisor must match the selector on disk and derive the same revision
from its registered policy. Only an immediate pending successor may
preserve the prior service group across final preparation before the PF
switch. Publication of P alone cannot start the candidate.

A matching acknowledgement requires a live exclusive supervisor lock,
fresh root-only record and the exact request. It gates fresh LAN
confirmation and final verification. It carries no authority to confirm,
extend the deadline, modify PF or write durable selections. On timeout,
the guardian reloads the previous PF bundle and publishes the recovered
terminal. It then requires network restoration before watchdog release.
A missing terminal acknowledgement leaves recovery to the armed watchdog.
The client lease database survives both selections. Already issued leases
and advertisements cannot be recalled by the firewall.
