# F-S01/1: bounded static IPv4 source-NAT preview

Status: Adopted scoped source extension after independent design and literal
vector review on 2026-10-20. Refs Core #46; POLICY-01/02/04, P-INPUT/CANON/LOWER/NAT.
This extends the existing immutable Candidate and PF compiler. It creates no
second intent layer, public endpoint, native operation or apply authority.

Read [policy v1](../../contracts/policy-v1.md), [P-M01](policy-model-v1.md),
[F-L01](filter-preview-lowering.md), [PRD](PRD.md), [EDD](EDD.md) and
[Test Design](TDD.md). The reviewed M2 baseline already includes explicit static
IPv4 source NAT. Linked publication/rdr and effective exposure remain outside
this smaller source capability. Core #45 and native admission do not gate inert
source development; they still gate every runtime/activation claim.

## Operator outcome and input

An operator can preview explicit outbound source translation together with the
same ordered access policy. Translation grants no access, creates no listener,
and never hides unsupported intent or widens an existing allow rule.

Extend `ParseCandidate` to admit only the existing exact source-NAT shape:

`{id,kind,source_zone_id,source_cidrs,egress_zone_id,translated_address}`

`kind` is exactly `source-nat-ipv4`. All six fields are required; unknown/duplicate
fields, invalid JSON, duplicate translation IDs, wrong types and malformed values
refuse. At most 128 translations. IDs use the existing grammar. The source zone
must be local; the egress must be the single transit zone, distinct from source.
`source_cidrs` contains 1..64 unique canonical IPv4 prefixes, each wholly inside
a source-zone network. `translated_address` is a canonical ordinary unicast IPv4
address: no unspecified, loopback, link-local, multicast, reserved/non-routed or
limited-broadcast address. Its interface ownership is checked against declared
facts by the compiler, not inferred by parsing unbound intent.

Reject overlapping source selectors between translations with the same source
and egress zones, even when translated addresses are equal. Translation order is
not policy priority. Reject exact or containing overlaps within one selector
list as ambiguous redundant intent. Check the bounded aggregate of at most 8192
raw selectors with a sorted adjacent-overlap scan, grouped by source/egress zone
and sorted by numeric network address then prefix length. Bytewise CIDR order is
only serialization order and cannot establish disjointness. Avoid an unbounded
or quadratic cross-product. Sort translation objects by ID and their
source CIDRs bytewise; do not change empty-translation candidate bytes or hashes.

At the initial F-S01 checkpoint publication/rdr was unsupported by the parser.
The later [F-P01/1](publication-preview.md) extends that same parser; F-S01's
compiler explicitly refuses publication-bearing Candidates before facts.
Unknown kinds and mixed unsupported kinds still return `ErrUnsupported` with no
Candidate. No partial translation subset is retained.
Malformed supported shapes return `ErrInput`. NAT64, binat, reflection/hairpin,
transit-origin, local-egress, dynamic address/port pools and static-port selection
are unsupported. This scope does not add a protocol or destination field to the
source-NAT wire shape.

## API and compatibility boundary

Add `CompileSourceNAT(candidate *Candidate, declaredFactsJSON []byte)` returning
the existing detached `*FilterPreview`, or nil and a fixed classified error.
Its profile is `openbsd-7.9-routed-static-snat-v1`. `CompileFilter` retains
F-L01/1: it explicitly refuses every nonempty translation array before lowering.
Broadening the parser must never let the old compiler silently omit translation.

Reuse the closed parser, facts validation, common prefix-work budget, immutable
exports, route checks, fixed gateway/control rules, ordered access semantics and
canonical encoder. Nil/zero Candidate refuses. No permissive second parser or
mutable Candidate accessor is added. New source compilation accepts an empty
translation list with the distinct F-S01 profile; F-L01 output remains byte exact.

## Declared binding and unsupported effects

Use exactly F-L01's bounded declared-static facts format; do not extend it with
native observations or unauthenticated safety booleans. Each source/egress zone
still has one declared interface. The translated address must equal an ordinary
IPv4 host address of that declared transit interface and exclude non-routed
addresses and actual interface-subnet network/broadcast endpoints (/31 and /32
retain host semantics). Its gateway-local identity is intentional; source-origin
gateway exclusions do not forbid the translated address. It is a declared correspondence, not proof of
current native address ownership. Source-NAT does not add an address or route.

Normalize each source selector after the existing gateway-local, non-routed and
actual IPv4 network/broadcast exclusions. Require a nonempty result and validate
its return route against the declared local source interface, even when no allow
rule intersects. Ambiguous/more-specific wrong-interface routes refuse as in
F-L01. No guessed return route or forward interface comes from names such as WAN.

Only enabled IPv4 TCP/UDP allow rules from that local source zone to the transit
egress can select source-NAT. Denies do not create translations; disabled rules
remain inert. An enabled IPv4 ICMP allow whose effective sources intersect this
SNAT scope in the same local-source-to-transit zone pair refuses
`ErrUnsupported`, rather than silently sending that selected
traffic untranslated. IPv6 rules and unrelated local/inter-zone traffic preserve
their existing filter behavior. Stock related-error/state behavior remains the
adopted baseline, with no stronger Core #97 guarantee.

A well-formed translation with no eligible allow intersection is retained as
`no_authorized_allow` and emits no rule. Its presence cannot create permission.
Fail every invalid translation before returning any usable preview, including
ones with no current allow rule.

## Permission-preserving partition and PF lowering

For each enabled IPv4 TCP/UDP allow to transit, intersect its effective source
prefixes with applicable effective SNAT selectors. Build disjoint fragments,
each mapped to exactly one translation ID/address, plus the exact untranslated
remainder. Normalize only within a single translation or the remainder; never
merge across translation identities. Sort the complete fragment list by canonical
prefix text. Charge intersection, subtraction, comparison and sorting work to
the one existing `prefixWork`; cap the aggregate fragment list at 4096.

The union must equal the original effective source set, with no overlaps or
omissions. Destination prefixes, port ranges, action, rule priority and interface
bindings stay identical. Expand the same paired ingress/egress passes for each
source fragment, effective destination and existing scalar service selector.
The ingress pass contains the original source tuple and the existing rule tag.
Only the final authorized egress pass for a translated fragment gets
`nat-to ADDRESS`. Keep the existing `tagged` and `received-on` bindings, TCP
`flags S/SA`, and `keep state (if-bound)` on both legs. No translation match rule,
extra pass, tag replacement, foreign table, anchor or dynamic selector is added.
Denies and fixed management/control/gateway rules are unchanged.

PF may allocate a source port under its normal nat-to semantics. No fixed source
port, exact translated port, network delivery or throughput guarantee follows.
This is why a selected IPv4 ICMP allow is refused in this first TCP/UDP profile.
The final line stays the compiler-owned default deny.

The release-source design basis is OpenBSD 7.9 `pf.c`/`pf_lb.c`, from retained
`sys.tar.gz` SHA-256
`c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1`.
PF_MATCH translation changes the tuple used by later selectors; therefore a
`match nat-to` followed by an original-source pass is unsuitable here. Final-pass
selection precedes its nat-to lookup, and original/translated state keys are
retained separately. This is static compiler-design evidence, not a native
syntax, state, packet or resource qualification. No PF/platform patch research
or experiment is part of F-S01.

Use existing per-rule tags and scalar labels. Fragment ordinals remain bounded
by total native rules; translation IDs never enter PF syntax. The header identifies
`Arxwall F-S01/1 declared-static source-NAT preview`. Options, tables and all
other spellings follow F-L01. Labels trace exact emitted pairs in the report.

## Review output and limits

Keep the existing review envelope, full original access/service intent and
per-rule disposition/count/labels. F-S01 adds `source_nat_fragments` to every rule
review: empty for disabled/deny/empty rules, otherwise the ordered complete
effective source partition. Each fragment has exactly `source_cidr`,
`translation_id`, `translated_address`; both translation fields are empty strings
for untranslated fragments. A translated fragment has both nonempty. IPv6 and
unrelated allow fragments are explicitly untranslated.

Add a root `translations` array in canonical translation-ID order. Every entry
contains `intent`, `source_cidrs` (effective normalized selector), `disposition`
(`emitted` or `no_authorized_allow`), `native_rule_count` and `labels`. The count
and labels include only egress rules carrying that translation, never extra
permissions or ingress rules. The rule review still counts all its emitted
ingress/egress pairs. Root native-rule count includes all fixed and user rules.

The policy revision binds the full admitted translation intent; facts revision
retains F-L01's exact meaning. PF SHA-256 binds exact output bytes. No synthetic
plan ID, native generation, current-authority/exposure count or apply token is
added. Replace F-L01's unsupported-NAT gap with the ordered literal
`Only explicit static IPv4 TCP/UDP source NAT is supported; publication and bounded logging are unsupported.`
All other ordered gap literals remain unchanged. A source translation list is
never presented as a complete publication/effective-exposure analysis or zero
Internet exposure.

Keep the shared 1,048,576 work-step, 4096 intermediate-prefix/fragment, 4096
native-rule, 1-MiB PF and 2-MiB review limits. Preflight counts and byte use before
unbounded expansion; check actual encoded sizes. No truncation, partial output or
silent non-NAT fallback. Every refusal returns nil; use existing `ErrInput`,
`ErrUnsupported`, `ErrRoute`, `ErrBudget` classes without echoing input content.
Do not change Candidate/F-L01 hashes, caps, native/state/recovery or Go baseline.

Malformed supported shapes, absent zone references, selector overlaps,
out-of-source CIDRs, invalid address classes and parser structural count/byte
limits are `ErrInput`, consistent with P-M01. Unsupported kinds or existing-zone
roles are `ErrUnsupported`; so are a translated address not declared on egress,
an empty effective source selector and a selected IPv4 ICMP allow. Malformed
facts, including a declared ordinary interface address at its actual subnet
network/broadcast endpoint, retain F-L01's `ErrInput` refusal before SNAT binding.
Numeric path refusal is `ErrRoute`.
Compiler prefix/work/expansion/output limits are `ErrBudget`. No partial result
is returned for any class.

## Independent source tests and remaining qualification

Before Go implementation, an independent Python oracle freezes literal input,
canonical Candidate/hash, exact PF/hash, review bytes/counts and refusal classes.
It does not call/import the product parser/compiler. Cover at least:

- Empty-translation F-S01 and byte-exact F-L01 compatibility; nonempty F-L01 refusal.
- One full SNAT scope, a partial source split with exact untranslated remainder,
  two disjoint selectors with different addresses, adjacent distinct identities,
  TCP and UDP, multiple ports/destinations, and an earlier overlapping deny.
- Set permutations versus semantic access-rule swaps; Unicode display text,
  changed translation identity/address, disabled and no-allow translations.
- Declared address/source/route mismatches, malformed/overlapping or mixed
  translation input, wrong roles, excluded/empty sources, ICMP refusal and
  independent IPv6 preservation. Every refusal has nil output.
- Independent source-set union/disjointness and no-extra-access checks; original
  and translated fresh/reply tuple reasoning with no native execution claim.
- Exact/cap+1 translation, prefix/work, complete native-rule, PF/review-byte
  limits; stable near-budget decisions; nil/zero, detached outputs, concurrency,
  parser/compiler bounded fuzz, existing model/filter regression corpus.

Required repository checks, focused static/race/advisory and separate bounded
parser/filter/SNAT fuzz runs bind a clean exact candidate. Independent design,
whole-diff implementation and evidence review precede normal PR merge. No hosted
status is fabricated. Earlier F-L01 and failed/HOLD receipts stay immutable.

Native PF parse, source/port translation and reverse-state tuples, ordering,
fresh/established flows, partial-state expiry, resource/abuse and no-publication
checks remain unrun and separately gated on the exact disposable OpenBSD profile.
Observed topology, native privilege, complete M2, #45 verifier/guardian/persistence,
activation and recovery are unavailable. No listener, key/credential operation,
deployment, native campaign, cap bypass or Core #97 work is authorized here.
