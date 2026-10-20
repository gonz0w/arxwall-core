# F-P01/1: bounded static IPv4 publication preview

Status: Adopted scoped source extension after independent design/vector review,
2026-10-20. Refs Core #46;
POLICY-01/03/04 and P-INPUT/CANON/LOWER/NAT/EXPOSURE. Read
[policy v1](../../contracts/policy-v1.md), [PRD](PRD.md), [EDD](EDD.md),
[Test Design](TDD.md), [F-L01](filter-preview-lowering.md) and
[F-S01](source-nat-preview.md). No native operation, endpoint or apply authority.

## Settled access semantics

The existing policy contract defines ordinary first-match access on the
post-destination-translation tuple. A publication links an exact existing enabled
allow; it does not create an allow, change rule order, override a deny or convert
that access rule to publication-only permission. A directly routed packet to the
target still follows the same explicit access rules. Multiple distinct public
tuples may link one exact allow. The mapping source scope never exceeds that
linked rule's sources, even if another broader allow exists.

F-P01/1 deliberately refuses a publication if ANY earlier enabled access rule
could match any surviving publication source at its translated target/protocol/
port. This includes an earlier allow or deny and partial overlaps. It does not
subtract shadowed sources, reorder rules or return a smaller usable mapping.
This bounded initial support restriction preserves first-match semantics while
making the publication's exact effective authorization independently inspectable.
Disabled or disjoint earlier rules do not conflict. No new product permission
decision is required to preserve these existing semantics.

## Candidate and compatibility

Extend the existing immutable Candidate with the exact policy-v1 shape:

`{id,kind,ingress_zone_id,external_address,external_port,protocol,target_zone_id,target_address,target_port,access_rule_id}`

`kind` is `publish-ipv4`; protocol is `tcp` or `udp`; ports are literal integers
1..65535. Both addresses are canonical ordinary routed-unicast IPv4 values.
Ingress is the sole transit zone; target is a distinct local zone and target
address is contained in its declared networks. The external address lies in the
declared ingress networks; actual declared interface ownership is a binding
check. Reject duplicate IDs across all translation kinds and repeated public
`(ingress,address,protocol,port)` tuples, even with disjoint source scopes.

The referenced rule must exist, be enabled IPv4 allow, name exactly ingress and
target zones, have exactly the target `/32` destination, and reference a matching
protocol service with exactly one singleton target port. Source CIDRs are copied
from that rule; no second source selector is introduced. Missing/mismatched
linkage is invalid input. Source NAT and publications share the existing total
128-translation bound. Unsupported kinds or mixed unsupported effects refuse;
malformed supported shapes return ErrInput. Hairpin/local ingress, transit or
gateway targets, dynamic addresses, NAT64/binat and arbitrary PF remain refused.

Canonical policy identity still sorts translations by ID and retains every
field. Existing empty/SNAT candidate canonical bytes and hashes stay unchanged.
CompileFilter still refuses all translations; CompileSourceNAT must explicitly
refuse publication-bearing candidates BEFORE facts. Neither may silently drop a
newly admitted translation. New CompilePublications returns the existing detached
FilterPreview under `openbsd-7.9-routed-static-publish-v1`, including mixed SNAT.
Empty and SNAT-only translation lists are accepted by this new compiler when
given its new facts profile, with the same distinct F-P01 header/report profile.
They do not fall back to the older compiler or accept an old facts profile.

## Declared binding and conflicts

The new compiler requires a closed declared-facts profile
`declared-static-publication-v1`: the same eight F-L01 root fields plus required
`listeners`. The decoded input remains at most 64 KiB. No old profile is silently
promoted. `listeners` is 0..128 exact `{address,protocol,port}` objects: canonical
unscoped/unmapped IPv4/IPv6, TCP/UDP and one integer port 1..65535. Identical entries
refuse. Sort by bytewise address, bytewise protocol, then numeric port for identity.
`0.0.0.0` conflicts with every
IPv4 address; `::` conservatively conflicts with IPv4 too, since no v6-only
socket observation exists. Exact IPv4 bindings conflict at their address;
ordinary IPv6-only address literals do not match an IPv4 publication. Missing
inventory is unavailable, not an empty array. An explicitly empty array means
declared none, never observed absence or permission to activate.

Bind external address to an actual host address in the declared ingress
interface's addresses. Refuse target in any gateway/excluded prefix or explicit
`protected_prefixes` declaration. The combined transit-source `localProtect` set
includes all local networks and MUST NOT be used as a target exclusion. Refuse
invalid interface-subnet network/broadcast target, ambiguous or wrong-interface
target route, and invalid return route for any surviving source. Normalize
sources with the existing routed/gateway/local/protected transit exclusions;
empty surviving source refuses. Every publication must bind, not only those
selected by a current traffic example. Reject matching declared listener and
management tuples. No listener is created, moved or disabled by this compiler.
These checks use declarations; native topology/listener ownership stays unknown.

## PF lowering

Reuse fixed stock-PF options/control/anti-spoof rules, immutable facts, charged
prefix work, ordered access and paired if-bound states. Insert numeric scalar
`match in on INGRESS inet proto PROTO from SOURCE to EXTERNAL port PORT rdr-to TARGET port PORT`
rules after fixed anti-spoof/management rules and before the gateway-destination
block and ordinary access. Generate in translation-ID then canonical-source order
with labels `arx_p_ID_r_ORDINAL` (ID hyphens become underscores). No match rule
uses pass, quick, a tag, native macro, dynamic selector or source rewrite.

Subsequent ordinary ACLs see translated address AND target port. The existing
authorized ingress pass sets its rule tag; its existing exact egress pass checks
the same tag and received-on interface. No extra pass or special publication-only
permission is generated. Nonselected sources/protocols/ports keep their original
gateway destination and are refused by existing controls. Target cannot itself
be a gateway/public tuple, so a later mapping cannot recursively translate it.
SNAT keeps F-S01 egress-pass behavior; inbound publication does not add SNAT.
The exact header is `# Arxwall F-P01/1 declared-static publication preview`.

Before implementation review, verify this narrow tuple/port timing and grammar
against the retained exact 7.9 source. Source reasoning is not native syntax,
state/reply, forwarding, resource or exposure qualification and is not PF #97 work.

## Review, bounds and independent vectors

Use one deterministic 1,048,576-operation work budget, 4096 intermediate
prefixes/fragments, 4096 native rules INCLUDING translation match rules, 1 MiB PF
and 2 MiB canonical review. Charge listener/conflict/earlier-rule comparisons,
source intersections, sorting and expansion. Any refusal returns nil, never a
partial artifact. Keep old F-L01/F-S01 literals byte exact.

The F-P01 review retains the exact F-S01 envelope, all original rule/service
intent, effective prefixes, labels and each rule's `source_nat_fragments`.
Root `translations` merges unchanged F-S01 SNAT entries and publication entries,
sorted by `intent.id`. Each publication entry has exactly `intent`,
`source_cidrs`, `disposition`, `original_tuple`, `translated_tuple`,
`access_rule_id`, `labels`, `native_rule_count`, `access_labels`.
`disposition` is `emitted`; there is no admitted empty-source publication.
Both tuple objects have exactly `zone_id`, `address`, `port`, `protocol`;
original uses ingress/external, translated uses target. `source_cidrs` contains
the complete surviving normalized linked-rule source set. `labels` and
`native_rule_count` count only translation matches; `access_labels` references
the already-emitted ordinary linked allow's ingress/egress pairs. Root count
includes fixed rules, matches and ordinary access. Do not duplicate access
rules/counts when several publications link one rule, hide restrictions or omit
intent. Report raw SHA-256 PF, new compiler profile and
domain-separated `arxwall-publication-facts-v1\n` facts hash. Coverage gaps retain
declared topology, unrun native behavior, stock PF #97 limits and absent
plan/verifier/activation/recovery. Replace only the old unsupported-translation
gap with `Static IPv4 TCP/UDP source NAT and publication are supported; bounded logging is unsupported.`
Add `Publication-linked allows also govern directly routed target traffic; listener absence is declared, not observed.`
This is a declared mapping review, never complete observed Internet exposure or
a plan/activation token. Missing/unsupported analysis is an error, not zero.

Malformed supported shapes, unknown/missing references, repeated IDs/public
tuples, linkage mismatches, address grammar/classes and policy/facts/listener
structural/count/byte violations are `ErrInput`. Unsupported kinds/existing-zone
roles, nonowned external address, excluded/protected/gateway target, empty source,
listener/management collision and any earlier matching source overlap are
`ErrUnsupported`. Numeric route/path refusal is `ErrRoute`; charged work,
prefix/expansion/PF/review limits are `ErrBudget`. Every class returns nil.

Freeze independent literal canonical policy/hash, PF/hash/count and canonical
review/hash vectors before Go edits. Cover TCP port remap, UDP identity/remap,
multiple publications per allow, mixed SNAT, IPv6 independence, set permutations,
direct-target ACL preservation, nonselected original tuple/source/port/protocol,
earlier full/partial allow/deny refusal, disabled/disjoint predecessor acceptance,
missing/broad/wrong/disabled linkage, duplicate tuples/IDs, gateway/protected/
listener/management conflicts, wildcard listeners, route/subnet /31 and /32,
128/129 translation/listener and byte/prefix/rule/work exact/cap+1 boundaries.
Use separate source/tuple reasoning with no product helper as the expected oracle.
Check detached storage, concurrent compilation, nil outputs on refusal and old
compiler refusal before facts. Run foundation/static/race and separately bounded
parser/filter/SNAT/publication fuzz checks plus focused advisory review. Preserve
all failed attempts and exact source-bound receipts before normal PR review.

Native parse, original/translated packets and reverse states, private direct
routing, all-state behavior, control/traffic/abuse/resource qualification, actual
listener/topology observation and all Core #45/M2 acceptance remain open. No
native campaign, rule activation, deployment or stronger PF control research.
