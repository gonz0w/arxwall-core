# F-L01/1: bounded stock-PF filter preview

Status: Adopted for scoped source implementation after independent review on
2026-10-20. Native qualification remains unrun.
Refs Core #46, [adopted scope](filter-preview-design.md),
[stock baseline](filter-preview-enforcement-gap.md), P-LOWER/P-FLOW/P-IPV6.

## Reviewable outcome and authority

`internal/policy.CompileFilter(candidate, declaredFactsJSON)` returns one immutable
filter preview containing the complete PF text for this restricted filter profile,
its SHA256, policy/facts/compiler identities, ordered source-rule review and
explicit coverage gaps. `PF()` and `Canonical()` return detached bytes. This is
one source compiler outcome, not a parallel pure-intent model or activation API.
There is no file/process/socket/DNS/native access, plan, safe boolean or grant.
Candidate validation and policy identity remain P-M01/1; re-read its private
canonical bytes using the existing strict decoder, without a permissive parser.

The private supplied-facts JSON is at most64KiB, depth8, exact root fields
`version`(1), `profile`(`declared-static-v1`), `routing_domain`(0),
`management_zone_id`, `interfaces`, `routes`, `protected_prefixes`, and
`additional_gateway_addresses`. It is synthetic/declared input, never a claim of
live observation, authority, freshness or trusted ingress. No verified flag.

- Exactly one interface object per candidate zone, shape `{name,index,addresses}`;
  candidate zones with multiple interfaces refuse this restricted profile.
  Names match the candidate literally, excluding lo0; indexes are distinct positive
  uint32 values. Each has1..16 unique canonical unscoped/unmapped numeric host
  address/prefix strings, at most256 total. No unspecified/multicast/loopback/
  limited-broadcast address. Each non-link-local address/prefix subnet is contained in that
  zone’s declared network; at least one such address is required. IPv6 link-local
  addresses may additionally occur and are required if the zone has IPv6 networks.
  Duplicate addresses across interfaces refuse. Every interface address is an
  automatic gateway-local exclusion. Addresses are declarations, not ownership.
- At most256 route objects `{prefix,interface}`; canonical masked numeric CIDR,
  explicit known interface, no repeated prefix even with identical egress.
  No recursive gateway, metrics, ECMP, dynamic route or foreign writer support.
- At most64 canonical masked protected prefixes and64 additional unique gateway
  unicast numeric addresses. All set-like lists sort canonically; duplicates
  refuse. Separate SHA256 identity uses `arxwall-filter-facts-v1\n` plus canonical
  normalized facts; candidate digest remains unchanged.
- Selected management zone must match ManagementPath and have local scope.
  Its destination must be one declared address on that interface. Source scope
  excludes all gateway-local origins, must remain nonempty, and must route back
  unambiguously through that interface. Its destination must be in the restricted routed-unicast class. The emitted
  packet allowance is TCP only;
  TLS1.3/fresh administrator authentication is an unimplemented verifier obligation.

## Exact admission/lowering profile

Use fixed compiler-owned literal syntax, explicit numeric addresses/ports/types,
quoted safe ASCII labels containing source IDs, and compiler tags. Display names
never enter PF. Required host controls/management precede user access rules;
ordered fresh access uses `quick`, followed by `block quick all`. Stock existing
state and related errors precede normal rule evaluation. No claim of a strict
outer error-code allowlist or fragmented-ND/complete-MLD validation.

Fixed options: `set block-policy drop`, `set ruleset-optimization none`,
`set state-policy if-bound`, `set reassemble yes`,
`set limit { states 10000, frags 1024 }`, `set timeout frag 30`, and
`set skip on lo0`. These are finite source profile settings, not measured memory,
throughput or flood qualification. No global pass-out, raw-fragment pass, scrub
MSS/TTL/DF rewrite, sloppy state, midstream TCP pickup, NAT/foreign or mutable tables/anchor/include,
RA/RS provisioning, multicast routing, bridging, HA or foreign rule/tag writer.
The future activation owner must verify exclusive whole-host profile and clear
old states as specified in EDD; preview alone cannot establish either.

All filter rules use scalar protocol/type/endpoint selectors, so one emitted
filter line is one native rule; port ranges are ranges, not port lists. Fixed
compiler-owned `const` tables represent gateway sets, protected/local source sets,
local-zone source sets and the four ND endpoint sets per IPv6 interface. At most
128 tables; definitions count toward bytes, not filter-rule count. Tables contain
only validated numeric prefixes, never native selectors. Table names use fixed
`arx_z00_` through `arx_z15_` prefixes from canonical sorted-zone ordinals,
keeping every name below PF’s32-byte table-name buffer. `zone_bindings` maps
each ordinal to the full ID, display name, interface/index; no truncation/hash collision. Empty unused tables may be omitted. No
negated address list is used: local anti-spoofing uses `from ! <ZONE_TABLE>`.

For each interface with IPv6, fixed stateless ND rules admit types135/136 only:
inbound from the zone’s IPv6 networks plus fe80::/10 and ::/128, to its own IPv6
addresses plus ff02::1/128 and ff02::1:ff00:0/104; outbound from its own IPv6
addresses plus ::/128 to those zone networks/link-local and multicast prefixes.
Stock PF supplies hop255 checking; local ND receivers supply their own checks.
The profile admits prepared-static link-local host MLD types130/131/132/143 in
and131/132/143 out, fe80::/10 source and ff02::/16 destination, stateless.
No generic allow-opts is emitted. RFC6980 concerns ND, not MLD. Other multicast
application membership/initialization profiles are outside this restriction.
IPv4 ARP is outside PF’s IP filter; no ARP validation guarantee is invented.

At ordinary rule evaluation, fixed anti-spoof rules block any inbound
gateway-local source **before every
inbound control/management/access pass**. DAD :: is not a gateway address.
Local interfaces then block sources outside their declared networks (plus IPv6 link-local);
transit interfaces block local-zone/protected source prefixes. Link controls
precede the remaining local/transit source checks only for their exact
gateway-local/multicast scope; they never precede the gateway-source block.
A separate fixed quick block to every gateway-local address follows the exact
management allowance and controls. Broad inter-zone intent cannot authorize it.
Gateway-originated application initiation has no implicit pass; management/state
replies and the explicit host controls are the exceptions. No DNS/DHCP/time/SSH
service allowance appears.

Normalize overlapping endpoint prefixes into disjoint minimal sets (canonical
text bytewise order), then subtract all gateway addresses from both source and
destination. Apply this fixed restricted routed-unicast exclusion set to both
endpoints and management sources: IPv4 `0.0.0.0/8`, `127.0.0.0/8`,
`169.254.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`; IPv6 `::/96`,
`::ffff:0:0/96`, `fe80::/10`, `fec0::/10`, `ff00::/8`. This is a small explicit
profile boundary, not a dynamic bogon feed or a complete IANA classification.
Keep RFC1918, ULA and documentation prefixes usable, including declared transit
intent. Additionally exclude network and directed-broadcast host addresses of
each supplied IPv4 interface subnet with prefix length0..30; /31 has two usable
hosts and /32 has no inferred broadcast. Reject an ordinary additional gateway, non-link-local interface address or
management destination in these excluded classes. The explicitly required IPv6
link-local interface address is an exception solely for local ND/MLD; its subnet
must lie within fe80::/10. It remains excluded from routed access and management. Local link controls have their
separate exact scope and do not use routed-unicast expansion.
 Transit source and
transit destination also exclude local-zone/protected prefixes. Local destinations
retain their zone networks. Preserve original intent in ordered review metadata;
record resulting CIDRs and empty-after-exclusions status rather than reporting
unknown effects as zero exposure. Disabled rules remain visible and emit nothing.
Any `log=bounded` rule refuses, including disabled intent, until a qualified log
resource policy exists. Nonempty translations already refuse at P-M01/1.
Same-zone rules refuse (no claim such traffic traverses a gateway).

Each enabled rule’s family must exist on both declared zone interfaces.
For every resulting source and destination prefix, require a containing longest
prefix route to the declared zone interface; any intersecting more-specific route
to another interface refuses. Missing, duplicate, ambiguous or wrong-zone egress
refuses the whole preview without partial output. The source check specifies the
restricted symmetric static return path. A caller route declaration supplies no
proof of actual packet delivery or observed topology.

Each enabled deny expansion emits an ingress quick block in source order. Each
allow expansion emits paired ingress/egress quick passes on the two interfaces,
with the exact original tuple and one quoted tag `arx_r_ID` (source ID verbatim; quoted safe ASCII, below64bytes); egress additionally requires
`received-on SOURCE_IF` and that tag. TCP uses `flags S/SA keep state (if-bound)`;
UDP uses `keep state (if-bound)`. Initial explicit ICMP policy supports only echo
requests (IPv4type8 / IPv6type128), whose stock replies use state. Other selected
types refuse this small profile, including disabled rules, rather than changing
fixed control restrictions. No reverse initiation is inferred.

Four-leg source reasoning: original ingress admits/tags and creates stateA;
original egress matches received-on/tag/tuple and creates stateB. Reverse ingress
matches stateB and reapplies its tag; reverse egress matches stateA. Interface
binding prevents a floating state bypassing the second leg. The two states are
not atomic: if one expires, a reverse packet lacking the other state falls to
normal rules/default deny; no flags-any/sloppy repair is added. A subsequent
allowed fresh initiation may create a missing state. Existing-state behavior is
stock PF, not re-evaluation of first-match policy on each established packet.
Native four-leg/state-expiry results remain unrun and gate runtime support.

## Bounded work, output and refusals

Limit all intermediate prefix sets to4096, and all prefix/route comparisons and
split steps to a shared1,048,576-operation budget per call. Check each growth
before append. Emit at most4096 actual native filter rules including every fixed,
control, anti-spoof, management and access rule. Options/comments do not count as
filter rules but count toward the1MiB PF byte cap. Check line count/bytes before
appending; maximum passes and cap+1 refuses, with no truncation or partial result.
Use bounded product-test cases at exact limits and multiplication-heavy inputs.
The full canonical review is separately capped at2MiB; no output on failure.

Fixed errors distinguish invalid candidate/facts, unsupported restricted profile,
route refusal and budget refusal. Nil/unavailable candidate refuses. A successful
report includes policy revision, facts revision, compiler profile, PF bytes/hash,
native count and ordered per-rule original/resulting endpoints, ID/name/service,
enabled/action/family and disposition. Coverage gaps always name declared-only
topology, unrun native parse/flow/resource checks, stock-control/backlog limits,
unsupported NAT/logging and unavailable plan/verifier/activation/recovery. Do not
claim effective traffic/exposure from this artifact alone.

## Independent expected vectors and required gates

Before code, independently author a retained Python-stdlib oracle and literal
facts/policy/expected PF/hash/review decisions, without calling/importing Go.
Cover IPv4/IPv6 exact bytes, source rule order and swap, disabled intent, hostile
display text exclusion, management separation, source/gateway/protected CIDR
exclusion and empty results, missing/ambiguous/wrong egress, same-zone and
unsupported control/logging, malformed/oversized facts and input permutations.
Include independent expected four-leg matrix and partial-state fail-closed
reasoning as a source specification, explicitly not simulated native proof.

Go tests replay literals, check immutable detached output/concurrency, prefix
exclusion invariants, all exact/cap+1 bounds, complete counts/bytes and no partial
output. Run bounded package/race/fuzz/static checks and repository
`make check lint test secrets go-check`. Perform focused advisory review of the
changed package/toolchain as applicable. Independent source review must pass.
Native parse/packet/state/resource campaigns remain unrun and unauthorized here;
no apply/confirm endpoint or deployment. Keep #46 and M2 acceptance open.

## Deterministic serialization proposal

Facts normalize interfaces by name, their addresses bytewise, routes by prefix
then interface, and protected/gateway arrays bytewise. Table definitions sort by
name and normalized entries bytewise. Fixed rule sequence is gateway-source
blocks (IPv4 then IPv6), controls by zone ID (ND in135/136, out135/136, then MLD
in130/131/132/143, out131/132/143), remaining anti-spoof rules by zone/family,
management sources, gateway-destination blocks, source-order access expansions,
and final default deny. Within a rule: source prefix, destination prefix, then
service range/type in canonical order; each allow ingress immediately precedes
its paired egress.

The canonical JSON report has exact fields `version`(1), `compiler_profile`,
`policy_revision`, `facts_revision`, `pf_sha256`, `native_rule_count`,
`zone_bindings`, `management`, `rules`, `coverage_gaps`. Raw PF bytes are held
separately and returned by `PF()`; canonical JSON binds them by exact raw SHA256,
with `sha256:` prefix. Compiler profile is
`openbsd-7.9-routed-static-filter-v1`.

Zone bindings contain `id`, `name`, `interface`, `index`, `table_prefix` in
canonical zone order. Management is `{intent:<complete original ManagementPath>,
source_cidrs:<after exclusions>}`. It describes TCP admission only; the verifier
remains unavailable. Ordered rules contain `{intent:<complete original Access>,
service:<complete referenced Service>,source_cidrs,destination_cidrs,disposition,
native_rule_count,labels}`. Disposition is `disabled`, `empty`, or `emitted`;
disabled rules have empty lowered arrays, labels and native count0. Labels are
listed in emitted order. Original intent/service preserves all display names,
source/destination fields and logging request. No null values or repaired text.

Source labels are `arx_r_<mappedID>_i_<ordinal>` and corresponding `_o_` labels;
ID hyphens map to underscores injectively and ordinal starts at0 for each source
rule expansion. Deny labels use `_d_`. Tags are `arx_r_<mappedID>`; all quoted
ASCII and below64bytes. Private table names use sorted-zone ordinals as above.
No display name enters PF; candidate/facts identity can appear only as fixed
comments containing their digest. PF uses LF and exactly one final LF.

Fixed errors are `ErrInput` (invalid facts/candidate), `ErrUnsupported`
(restricted profile), `ErrRoute` (numeric path refusal) and `ErrBudget`
(work/output bound). Every refusal has nil output.

Coverage gaps are the following ordered literals:

1. `Topology facts are declared, not native observations.`
2. `Native syntax, flow, state and resource qualification is unrun.`
3. `Stock PF related-state/ND/MLD semantics; stronger controls are deferred in Core #97.`
4. `NAT/publication and bounded logging are unsupported.`
5. `Plan, verifier, activation and recovery authority are unavailable.`
6. `PF text alone does not establish effective traffic or exposure.`

Independent review freezes exact line spelling/table names/labels in the retained
oracle before implementation; these are internal serialization choices with no
public compatibility or native qualification claim.
