# Filter-only PF preview and lowering scope

Status: Stock-PF baseline adopted by the maintainer on 2026-10-20; concrete
[F-L01/1 lowering](filter-preview-lowering.md) independently reviewed for source
implementation. No native result.
Refs Core #46; P-LOWER/P-FLOW/P-IPV6. Builds on
[P-M01/1](policy-model-v1.md), [policy v1](../../contracts/policy-v1.md),
[ownership ADR](../../adr/0025-typed-policy-ownership.md), [PRD](PRD.md),
[EDD](EDD.md) and [Test Design](TDD.md). No runtime adoption or native result.

The maintainer approved the two recommended directions: static IPv4/IPv6 with
essential related errors and neighbor discovery, explicit ping policy and bounded
fragment reassembly; and direct trusted-LAN HTTPS confirmation using TLS 1.3,
locally trusted server identity, fresh administrator authentication and a new
connection. Dynamic IPv6/router advertisements remain outside this first profile.
SSH stays disabled by default. Inaccessible confirmation enters recovery. This
authorizes source development only, not firewall activation, certificate setup,
credential changes or a native campaign. Core #45 still gates the real verifier,
trusted ingress corroboration and independently armed recovery authority.

The maintainer subsequently selected stock OpenBSD PF as the baseline and moved
stronger control-packet enforcement and possible PF/platform patch work to
[long-term backlog #97](https://github.com/gonz0w/arxwall-core/issues/97).
This explicitly supersedes the earlier strict-control emission hold. It does not
claim those stronger guarantees are met or authorize platform changes. The
compiler must describe stock state/normalization behavior honestly; current
native validation and activation/recovery gates remain distinct.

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
- For fresh access admission, the first enabled matching rule wins; unmatched
  traffic denies. Existing state hits follow stock PF state processing before
  ordinary rules. No implicit
  inter-zone/outbound permission and no inferred reverse initiation. Replies and associated errors use
  stock PF state semantics; the exact generated profile still needs native qualification.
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

## Engineering design required before an emitter

| ID | Missing decision | Why existing documents do not answer it |
| --- | --- | --- |
| F-D1 | Freeze the adopted static dual-stack control direction as exact predicates and map each to PF enforcement, local-stack validation or unsupported-profile refusal | No drop-all-ICMPv6 shortcut, dynamic router discovery or invented native guarantee. Local-input checks cannot establish equivalent forwarding checks. |
| F-D2 | Reviewed lowering and native qualification for ingress, forwarding/egress and state replies; freeze any new packet-admission behavior | First-match/default-deny/reply behavior is already required. Deterministic syntax/order/labels, optimizer settings, checked expansion and an adequate state-binding mechanism are engineering choices review may resolve without new human permission. New TCP admission, fragment treatment or resource-policy behavior must not be inferred from PF defaults. |
| F-D3 | Lower the adopted direct HTTPS/TCP management path over its declared trusted zone/interface, family/address/source scope/port | The chosen transport is TLS 1.3 with fresh postactivation administrator authentication and a new full TCP/TLS connection. It supplies no implemented verifier; Core #45 still requires trusted ingress/path evidence, job/candidate binding, replay defenses and recovery. |

## Concrete proposal for the missing packet matrix

The directions above are adopted. The exact predicates and their enforcement
mapping below remain a source design proposal. Review must complete the type/code,
direction, source/target, link and state conditions before generating an artifact.

| Packet class | Proposed first-profile treatment | Remaining review/decision |
| --- | --- | --- |
| Ordinary forwarded TCP/UDP or operator-selected ICMP | Apply ordered typed access with default deny; permit only its qualified state replies | Engineering lowering must demonstrate both ingress and egress semantics. Do not invent broad return-initiation or midstream-TCP admission. |
| IPv4/IPv6 related errors and PMTU | Use stock PF association to permitted states, with its structural/tuple/TCP sequence checks; no unconditional global error pass | A closed outer type/code allowlist before state matching is deferred. IPv4 source-quench/redirect can associate to transport state; IPv6 redirect is outside that mapping. Native legitimate/forged/unrelated cases remain unrun. |
| IPv6 link maintenance: types 135/136; host-side multicast membership 130/131/132/143 | Keep control on its declared link; never forward it between zones. Retain NDP/DAD and prepared-static host membership using stock PF checks and local receiver validation. Refuse configurations requiring RA/RS learning/advertising or multicast routing | Complete the exact static role predicates and PF/local-stack mapping. Interface names do not establish roles. An explicit fragmented-ND ban and complete MLD Router Alert validation are deferred; general allow-opts cannot supply those guarantees. |
| IPv6 echo and redirect/optional control | Keep echo initiation under explicit typed service policy; no standalone redirect, mobility or optional routing-service allowance | IPv4 redirect association through existing transport state remains possible under the adopted stock baseline; this does not imply IPv6 redirect admission. |
| Explicit application/diagnostic services | Preserve ordered TCP/UDP and family-specific ICMP intent; no implicit DNS/DHCP/time/echo initiation | Required local controls precede user rules. Unsupported user-selected control types refuse; related-error state handling remains stock behavior. |
| Gateway management | Direct HTTPS/TCP only on the declared trusted management zone/interface and gateway address/source/family/port; deny broad inter-zone substitution | A new full postactivation TCP/TLS 1.3 connection and fresh administrator authentication are required. Old sessions/keep-alive, TLS resumption/0-RTT, forwarded headers and loopback/tunnel substitution cannot supply proof. Browser authentication is separate from appliance-peer mTLS. |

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

Bounded reassembly precedes transport filtering, with no raw-fragment bypass or
automatic DF clearing, MSS/TTL rewrite or sloppy/midstream TCP pickup. Preserve one
normalized IPv4 view; do not claim universal IPv4 overlap rejection. IPv6 overlap
handling follows stock reassembly. The stronger fragmented-ND prohibition is a
backlog objective, not a native gate for this adopted baseline. Exact finite
native counts/timeouts and stack behavior require separate qualification; portable
source checks do not establish them. Unsupported user-selected control intent
must refuse explicitly, never silently disappear or override fixed restrictions.

Existing product authorization covers the engineering lowering, literal oracle
and enforcement mapping under these adopted directions. Future changes to this adopted baseline or the confirmation direction require
explicit review; the stock-control amendment above is already authorized.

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

F-D1/F-D3 product directions are adopted. Complete independent review of the
concrete lowering, predicates, enforcement mapping and expected vectors before
implementation. Keep native/activation gaps explicit: a source preview must not
disguise missing control semantics or claim that a PF text template establishes
kernel behavior, trusted path verification or safe activation.

The [release-source findings and deferred guarantees](filter-preview-enforcement-gap.md)
record stock state/normalization limitations and correct earlier overstatements.
They inform the baseline and long-term backlog rather than blocking the current
source compiler. No kernel patch or additional enforcement boundary is selected.
