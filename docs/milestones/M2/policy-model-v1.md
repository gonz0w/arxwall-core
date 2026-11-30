# P-M01/1: bounded unbound policy candidate

Status: Adopted for scoped source implementation after independent design review
on 2026-10-20. Refs Core #46. Runtime/native adoption remains unavailable.
This narrows [policy v1](../../contracts/policy-v1.md) and the
[M2 Test Design](TDD.md) to P-INPUT/P-CANON. No native compiler, plan,
endpoint, privilege, PF operation or activation authority is introduced.

## Product outcome and API

`internal/policy.ParseCandidate([]byte)` returns a closed immutable candidate or
a fixed classified error. `Canonical()` returns detached bytes; `Revision()`
returns the policy-v1 domain-separated SHA-256 identity. A candidate is unbound
intent, not proof of existing interfaces, routes, gateway addresses, reachability,
effective exposure or safe activation. There is no valid/safe/allow capability.

The first P-M01 checkpoint accepted the existing exact v1/profile root shape with
zones, services, ordered access rules and management-path intent, requiring empty
`translations`. [F-S01/1](source-nat-preview.md) subsequently extends this same
Candidate parser with the reviewed static IPv4 source-NAT subset and its separate
compiler profile. [F-P01/1](publication-preview.md) adds the exact linked static
IPv4 publication shape and separate declared-listener compiler profile. Other
translation kinds remain unsupported; F-L01 refuses every nonempty translation
list and F-S01 refuses any publication. Nothing is silently
removed. Parsing grants no native observation, topology or activation authority.

## Input and semantic contract

Keep the existing 256-KiB byte, 16-zone, 256-service, 512-rule, 64-interface,
64-prefix-per-list, 32-range/type and identifier/display bounds. Bound nesting to
eight containers. Reject duplicate/unknown/missing keys, extra JSON values,
invalid UTF-8, unpaired UTF-16 escapes, nulls, wrong JSON types and all number
forms except unsigned decimal integers without leading zeros. Reject duplicate
IDs/interfaces/CIDRs, conflicting zone networks, dangling references, family
mismatches and local endpoint prefixes outside declared zone networks.

Enforce exact object shapes and field grammar from policy v1. At most one zone
is transit. Transit endpoint prefixes remain explicit intent; exclusion of local
and gateway addresses is a later lowering/binding obligation. Service ranges and
ICMP types must already be sorted, unique and nonoverlapping as specified in v1.
ManagementPath has exactly `zone_id`, `family`, `source_cidrs`,
`destination_address`, `destination_port` and `transport_profile`. The zone must
exist; family is exactly `ipv4` or `ipv6`. Its 1..64 source prefixes are unique
canonical prefixes of that family and follow the endpoint rule: local sources
are contained in a declared network of their zone; transit sources may describe
remote prefixes as unbound intent. The destination is a canonical unscoped,
unmapped numeric address of that family, excluding unspecified, multicast and
IPv4 limited broadcast. The destination need not lie in a connected zone network:
this is intent, with no actual gateway/address proof. The port is a literal
integer 1..65535 and transport is exactly `fresh-authenticated-path-v1`. This
existing semantic name grants no verifier capability.

## Identity and independent evidence

Sort only declared set-like arrays: zones/services by ID, interface/CIDR lists
bytewise; preserve rule order and Unicode display text. The restricted first-party
JCS encoder sorts fixed ASCII member names, emits bounded integer literals, uses
minimal JSON escapes and preserves valid non-ASCII UTF-8, including U+2028/U+2029
and `<>&`. No normalization or repairing invalid text. The revision is SHA-256 of
`arxwall-policy-v1\n` plus canonical bytes, with lowercase `sha256:` prefix.

Before implementation, an independent reviewer supplies literal normalized
documents and expected canonical bytes/digests using a separate Python oracle,
without importing the Go parser/normalizer. Include equivalent set permutations,
semantic rule-order differences, Unicode/escape fidelity, genuine zero numeric
values and one maximum-shaped structural vector. Tests cover every rejection
class and exact/cap+1 boundaries; bounded parser fuzz and race checks follow.
No process, socket, timer, native or resource-performance claim is needed.

## Remaining gates

This materially advances #46 without closing its complete native lowering and
traffic criteria. [F-L01/1](filter-preview-lowering.md) supplies separately scoped source-only
stock-PF filter lowering from declared facts. Native PF/control qualification,
F-S01/1 adds scoped source-NAT lowering and F-P01/1 adds scoped publication
lowering. Observed topology/listener binding and independent traffic
effects remain unimplemented/unqualified. #45 recovery/verifier/
storage decisions still block mutation; #89 and its coordinated native toolchain
gates remain separate. No security setting, installed service or deployment.
