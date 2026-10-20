# Stock-PF baseline and deferred stronger controls

Status: Maintainer decision adopted 2026-10-20; source findings are not native
qualification or an established general vulnerability. Refs Core #46,
[preview design](filter-preview-design.md) and
[long-term backlog #97](https://github.com/gonz0w/arxwall-core/issues/97).

The maintainer selected stock OpenBSD PF as Arxwall’s baseline and deferred extra
strict control-packet guarantees and possible platform/PF patch work until much
later. The earlier strict-control emission hold is superseded. Static dual-stack,
explicit ping policy, bounded reassembly and direct trusted-LAN HTTPS confirmation
remain adopted where compatible with that baseline. No stronger guarantee below
is claimed satisfied; no platform change or upstream contribution is authorized.

## Evidence and correction

The retained base-release sys.tar.gz has SHA256
`c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1`,
matching the retained signed OpenBSD 7.9 manifest. Twelve relevant public source
files at mirror commit `747740863ce9e6890008c88b7d0ac4946fcf2d67` were compared
byte for byte with the archive and match. No kernel, VM or packet test ran.
This is source reasoning about that base release, not a patched installed host.

| Seam | Source-proven behavior | Current contract and deferred work |
| --- | --- | --- |
| Related ICMP | [pf_icmp_mapping, pf.c2972–2982](https://github.com/openbsd/src/blob/747740863ce9e6890008c88b7d0ac4946fcf2d67/sys/net/pf.c#L2972-L2982) includes IPv4 source-quench/redirect; [pf_test, pf.c8410–8458](https://github.com/openbsd/src/blob/747740863ce9e6890008c88b7d0ac4946fcf2d67/sys/net/pf.c#L8410-L8458) checks state before ordinary rules. [IPv6 redirect is explicitly outside that related mapping](https://github.com/openbsd/src/blob/747740863ce9e6890008c88b7d0ac4946fcf2d67/sys/net/pf.c#L3078-L3091). | Use stock association for permitted state. This is normal stateful architecture, with structural/tuple and TCP sequence validation, not arbitrary new data access. A narrower outer type/code policy before state association is deferred. |
| Fragmented ND | [pf_reassemble6, pf_norm.c891–904](https://github.com/openbsd/src/blob/747740863ce9e6890008c88b7d0ac4946fcf2d67/sys/net/pf_norm.c#L891-L904) removes the fragment header **and retains PACKET_TAG_PF_REASSEMBLED**, consumed for refragmentation. Atomic headers remain in the packet and are traversed without reassembly. The inspected local input/ND paths did not identify a later RFC6980 rejection guard. | Correct the earlier overstatement: provenance is not wholly lost. No normal pf.conf predicate or later local ND guard was established by this bounded review. An explicit non-atomic/atomic fragmented-ND ban is deferred. This is not a native acceptance or exploit result. |
| MLD | [pf_walk_header6, pf.c7950–7969](https://github.com/openbsd/src/blob/747740863ce9e6890008c88b7d0ac4946fcf2d67/sys/net/pf.c#L7950-L7969) checks hop1/link-local source and handles Router Alert specially; inspected mld6_input adds no requirement for presence/value0. | Prepared-static host membership uses stock checks. Complete Router Alert/header validation and unspecified-source initialization support remain deferred. General allow-opts is not that validation. |

The [7.9 PF manual](https://man.openbsd.org/OpenBSD-7.9/pf.conf.5#STATEFUL_FILTERING)
documents state lookup and related source-quench behavior. A stricter source-quench
policy also relates to [RFC6633](https://www.rfc-editor.org/rfc/rfc6633.html).
The RFC6980 fragment prohibition concerns ND, not MLD.

## Threat and path boundaries

PF association requires a matching existing state and matching embedded flow;
TCP additionally checks quoted sequence information unless a sloppy state is
used. Forged controls therefore require reaching that path and knowing/guessing
the matching information; a receiving host must also act on the control for
that effect. This inspection establishes no working exploit. OpenBSD local
IPv4 redirect acceptance defaults off and router-mode input rejects redirects;
forwarded destinations have their own receiver behavior.

ND is principally an on-link concern: PF and local ND input require hop255,
and ordinary routed forwarding decrements it. Multicast/link-local scope limits
also matter. The local appliance’s receiver checks do not validate a plain
bridge’s recipients, and the routed profile does not support a bridge. No
Internet-wide ND bypass or automatic cross-zone forwarding follows from this
finding. Existing on-link spoofing risks, interface roles and allowed control
scope still need explicit qualification. MLD concerns host membership handling,
not a new unqualified multicast-routing service.

Stock PF remains a credible lab/appliance baseline. The earlier draft
overspecified stronger control guarantees before establishing an enforcing
primitive. These are bounded policy/compliance and hardening questions, not a
reason to replace PF or to assert a general security defect.

## Remaining gates

The compiler still needs independently reviewed complete deterministic lowering,
literal vectors, owned source checks and native parse/dual-stack/control/state
qualification for its exact candidate. Paired interface-bound states/tags remain
an engineering proposal until independently reviewed and natively qualified.
Core #45 separately gates the real HTTPS verifier, trusted ingress, guardian,
activation, storage and recovery. A source artifact grants no activation
permission. No kernel patch architecture, packet broker or second enforcement
service is selected. Native campaigns and live changes require separate scope.
