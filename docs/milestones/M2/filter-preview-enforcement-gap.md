# Release-source control enforcement gap

Status: Independently inspected source-design blocker, 2026-10-20. No native
execution, traffic, compiler implementation or weaker profile adoption.
Refs Core #46/P-IPV6 and the [adopted directions](filter-preview-design.md).

The maintainer's static dual-stack and direct HTTPS confirmation directions remain
adopted. The blocker is whether the proposed strict control predicates can be
enforced by a stock OpenBSD 7.9 PF ruleset plus its local input stack. A successful
text renderer must not silently replace those predicates with native defaults.

## Release-source evidence

The inspected base-release sys.tar.gz matches SHA256
`c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1`
in the retained OpenBSD 7.9 signed release manifest. The archive was read locally;
selected research files were copied into a new private workspace location. No
retained archive or historical receipt was changed, and no VM/compiler/daemon was
run. This is base-release source inspection, not qualification of an installed or
patched kernel. Source archive: [official 7.9 sys.tar.gz](https://cdn.openbsd.org/pub/OpenBSD/7.9/sys.tar.gz).

| Contract seam | Release-source finding | Consequence |
| --- | --- | --- |
| Closed related-ICMP type/code restrictions, including no implicit source-quench/redirect allowance | sys/net/pf.c lines 2972-2982 classifies IPv4 SOURCEQUENCH and REDIRECT as related errors; lines 8410-8426 and 8442-8458 consult state before filter rules | A matching transport state can pass these packets before ordinary quick blocks or type/code rules. Paired if-bound states do not insert a pre-state control filter. A type-only ruleset cannot promise the proposed closed matrix. |
| Reject fragmented neighbor discovery while retaining legal transport fragments | sys/net/pf_norm.c lines 891-916 removes the IPv6 fragment header during reassembly. Inspection of the relevant ICMP/ND/fragment paths did not establish an equivalent fragmented-ND guard at local delivery | Assigning RFC 6980 enforcement to the local stack is unsupported by this inspection. Rejecting every IPv6 fragment would contradict the adopted fragment-support direction; claiming a receiver guard without locating it is insufficient. |
| Complete host MLD validation | sys/net/pf.c lines 7950-7969 checks hop limit/link-local source and handles Router Alert specially, but does not require its presence/value zero; inspected mld6_input does not add that check. PF also rejects unspecified-source MLD before user rules | A broad allow-opts rule supplies no missing validation. Prepared static scope may exclude initialization, but cannot claim complete Router Alert or unspecified-source initialization support. |

The [7.9 PF manual](https://man.openbsd.org/OpenBSD-7.9/pf.conf.5#STATEFUL_FILTERING)
also explicitly illustrates related source-quench passing through a TCP state.
These are expressibility/contract gaps, not merely missing native test results.
They must remain distinct from later native qualification of a correct design.

## What can proceed and what remains held

Paired ingress/egress if-bound states and compiler-owned tags remain a plausible
engineering mechanism: pf.c permits same flow keys on distinct interfaces,
checks the interface during lookup and reapplies stored tags. A complete design
still needs four-leg and partial-state-expiry reasoning, independent literals,
native parse and flow tests. These mechanisms do not close the control gaps.

Preserve the stricter control contract until a concrete release-specific
enforcement prerequisite is located or reviewed. Alternatively, explicitly amend
the first profile to expose stock PF's related-control and receiver limitations.
That alternative can deliver related deprecated/redirect messages and cannot
claim the missing fragmented-ND/MLD predicates; it is not currently adopted.
Selecting a kernel patch, new packet-processing boundary or weaker semantics
silently is outside this renderer slice.

Keep Core #46 and PR #96 open/Draft. No incomplete successful artifact, stub that
always refuses or helper-only progress claim is added. Core #45's actual HTTPS
verifier/ingress/recovery authority remains a separate activation gate regardless
of how this source-design blocker is resolved.
