# Filter-only PF preview and lowering scope

Status: Proposed for independent design review; implementation is held on the
packet-policy decisions below. Refs Core #46; P-LOWER/P-FLOW/P-IPV6. Builds on
[P-M01/1](policy-model-v1.md), [policy v1](../../contracts/policy-v1.md),
[ownership ADR](../../adr/0025-typed-policy-ownership.md), [PRD](PRD.md),
[EDD](EDD.md) and [Test Design](TDD.md). No runtime adoption or native result.

## Bounded product outcome

The next component would produce a deterministic, inspectable filter-only PF
preview from a P-M01/1 candidate and explicitly supplied static topology facts.
It performs no native observation/parse, DNS lookup, process/socket/file I/O,
PF operation, plan creation or activation. It grants no permission or safety
capability. A source preview is not a running firewall or a complete M2 compiler.

Keep translations unsupported. The initial lowerer also explicitly refuses
`log=bounded`: the existing semantic token does not yet define a qualified log
rate/sink/resource policy, and must not become unbounded PF logging. No silent
omission, truncation, approximation or implicit policy/management bypass.

The reviewable output would retain policy revision, separate compiler/profile
identity, artifact hash, stable source-rule labels and declared coverage gaps.
Disabled rules remain in policy identity and emit no permission. This is an
internal component, not a new public API, helper/service or apply wire format.
Do not add a stub that always refuses merely to claim implementation progress.

## Semantics already constrained by adopted documents

- Whole-host routed static OpenBSD 7.9, routing domain zero; no adoption of foreign
  rules/anchors/tables, dynamic interface groups, routing domains or HA behavior.
- First enabled matching access rule wins; unmatched traffic denies. No implicit
  inter-zone/outbound permission and no inferred reverse initiation. Replies use
  the separately qualified state profile.
- Rule order and exact address family survive lowering. User IDs label intent;
  display names never enter native syntax. No raw PF, hostnames, includes, paths,
  arbitrary macros or options are accepted.
- Local endpoint prefixes stay within their declared zone. Transit destinations
  exclude protected/local prefixes and gateway-local addresses; transit source
  processing rejects spoofed local sources. Numeric route/egress ambiguity refuses.
- Gateway-local management is separate from inter-zone access and cannot be
  authorized by a broad transit/inter-zone rule. ManagementPath's transport name
  is a semantic obligation, not proof of a concrete verifier or packet protocol.
- Use the existing proposed 4096-native-rule and 1-MiB artifact caps, including
  every fixed/control/anti-spoof/access rule in the rule count. Check expansion
  arithmetic before allocation/emission. Exact cap passes, cap+1 refuses with no
  partial artifact. These bounds are not measured RSS/throughput qualification.

## Actual decisions required before an emitter

| ID | Missing decision | Why existing documents do not answer it |
| --- | --- | --- |
| F-D1 | Exact fixed IPv4/IPv6 control and normalization/anti-spoof profile: permitted types/codes, source/destination/link scope, router behavior, fragment/normalization treatment and its placement relative to user rules | POLICY-02 and P-IPV6 require qualified neighbor/router/error/PMTU behavior and explicitly prohibit a drop-all-ICMPv6 shortcut. They provide no complete packet matrix or PF lowering. Copying a native loopback fixture would invent a gateway policy. |
| F-D2 | Reviewed lowering and native qualification for ingress, forwarding/egress and state replies; freeze any new packet-admission behavior | First-match/default-deny/reply behavior is already required. Deterministic syntax/order/labels, optimizer settings, checked expansion and an adequate state-binding mechanism are engineering choices review may resolve without new human permission. New TCP admission, fragment treatment or resource-policy behavior must not be inferred from PF defaults. |
| F-D3 | Concrete packet semantics of the management control path, including transport protocol and its relationship to the fixed control profile | ManagementPath supplies family/address/source scope/port and `fresh-authenticated-path-v1`, but no concrete transport/verifier. Core #45 must not be silently replaced by a TCP assumption, trusted forwarded header or automatic broad allow. The full guardian/storage decision does not block drafting/source work; its unresolved transport can block the management part of a complete PF preview. |

## Concrete proposal for the missing packet matrix

The following is a review proposal, **not adopted behavior**. It separates
invariant constraints from the actual choices still required for F-D1/F-D3.
Review must complete the type/code, direction, source/target, link and state
conditions for every admitted class before generating a PF artifact.

| Packet class | Proposed first-profile treatment | Remaining review/decision |
| --- | --- | --- |
| Ordinary forwarded TCP/UDP or operator-selected ICMP | Apply ordered typed access with default deny; permit only its qualified state replies | Engineering lowering must demonstrate both ingress and egress semantics. Do not invent broad return-initiation or midstream-TCP admission. |
| IPv6 control errors: types 1/2, type 3 codes 0/1, type 4 codes 0/1/2 | Retain the essential and normally-needed classes, constrained to valid affected permitted traffic; no unconditional global ICMPv6 allow | Freeze exact association/validation and local-versus-transit handling; independently test forged, unrelated and legitimate remote-router errors. |
| IPv6 link maintenance: types 135/136; router messages 133/134; multicast membership 130/131/132/143 | Keep control link-local in scope; never forward it between zones. Bind behavior to explicit existing interface roles, not a name such as WAN | Choose the exact static-profile roles, source/target/header checks, DAD/router/multicast cases and refusal of unsupported roles. No automatic RA acceptance or new routing service. |
| IPv6 echo and redirect/optional control | Keep echo initiation under explicit typed service policy; propose no implicit redirect, mobility or optional routing-service allowance | Adopt or amend this diagnostic/redirect boundary explicitly; it is not a blanket application of an external RFC's default recommendations. |
| IPv4 required error/PMTU behavior | Preserve validated control needed by permitted traffic; no implicit DNS/DHCP/time/echo service allowance | Freeze exact type/code/state/local-transit matrix alongside IPv6. This packet does not infer it from ICMPv6. |
| Gateway management | Use only the declared gateway address/source/family/port and the selected concrete transport; deny broad inter-zone substitution | F-D3 must select the packet protocol. HTTPS/JSON appliance-peer adoption does not choose the fresh management verifier's transport. |

[RFC 4890 sections 4.3/4.4](https://www.rfc-editor.org/rfc/rfc4890.html#section-4.3)
distinguish transit errors from local link configuration and identify the IPv6
classes above. They do not choose Arxwall's interface roles or private trust policy.
[RFC 8201 section 4](https://www.rfc-editor.org/rfc/rfc8201.html#section-4)
requires checking that PTB payloads correspond to transmitted traffic. A type-only
PF pass cannot be described as that validation without evidence.

The [OpenBSD 7.9 PF manual](https://man.openbsd.org/OpenBSD-7.9/pf.conf.5)
documents last-match evaluation, `quick`, state lookup before rules, TCP flag
handling and rule optimization. Therefore source review can choose fixed explicit
mechanisms for the already-required first-match behavior; native tests must prove
that the complete generated program preserves it. No user permission is needed
merely to disable an optimizer or choose deterministic labels. A new admitted
packet class or weakened state/fragment boundary is a different behavior decision.

This packet does not choose those security semantics. The requested review should
identify an already adopted decision if one exists, or return a precise decision
request with a complete proposed packet matrix. Existing product authorization
covers routine implementation choices; these are concrete unresolved behavior,
not requests for permission to write ordinary source.

## Source design after the decisions are frozen

Keep candidate validation/identity owned by `internal/policy`. Lower only its
validated immutable model; do not introduce a second permissive JSON parser.
Topology input must distinguish declared/synthetic facts from actual native
observations. It needs explicit interface identity/routing domain, numeric
addresses/routes, gateway-local addresses and protected prefixes. Validate internal
consistency and refuse ambiguity; caller-supplied names or a `verified` boolean
cannot establish live authority. Review the exact private representation with the
lowering matrix before coding; no public schema is invented here.

Preflight the complete expansion with checked counts and byte limits, then emit
only fixed compiler-owned syntax. Preserve source rule order and stable labels;
never let sorted sets imply reordered policy. Hash the completed detached artifact
separately from P-M01/1's unchanged policy digest. No usable artifact is returned
on unsupported profile, missing control/management semantics or any budget failure.
Native generation/ownership, topology freshness, safe activation and path proof
remain separate facts; textual equality cannot supply them.

## Test Design and review gates

1. Independently author literal PF bytes/labels/artifact hashes and a packet matrix
   for the adopted F-D1/F-D2/F-D3 profile before implementing the renderer. Include
   IPv4/IPv6, conflicting ordered rules, disabled rules, ingress/egress and allowed
   state replies, transit spoof/local/gateway exclusions and management boundaries.
   The oracle must not import the product renderer or accept its own safety flag.
2. Pure source tests cover exact stable bytes, display-text exclusion, profile and
   tuple fidelity, independent rule-order differences, unsupported logging/NAT,
   ambiguity refusal, immutable output and checked maximum/cap+1 expansion/bytes.
   Bounded race/fuzz checks must use inert data and no child/socket/native fixture.
3. After source review and ordinary repository gates, native parse-only and
   independent disposable dual-stack/control/state-flow tests qualify their exact
   candidate/profile. No native campaign is authorized by this document. Syntax
   success alone does not establish reachability, safe exposure or activation.
4. Keep #46 and M2 acceptance open. NAT/publication/exposure lowering, native
   defenses and #45 guardian/authority/recovery/verifier/storage gates remain
   separate. No apply/confirm endpoint, service installation or deployment.

## Current review boundary

Until F-D1/F-D3 are adopted and F-D2 has a reviewed faithful lowering, the useful deliverable is this concrete compiler
scope, existing-semantics inventory, decision table and test design. Implementing
an incomplete PF template or disguising missing control rules as a successful
preview would violate the adopted behavior. No generic infrastructure is needed
while these packet-policy decisions remain open.
