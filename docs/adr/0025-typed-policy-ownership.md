# Typed policy, identity and PF ownership

Status: **Proposed, for Core #44 review.** Date: 2026-10-16. Applies to M2;
M1 observation never implies adoption or write authority.

## Proposed decision

Use [policy v1](../contracts/policy-v1.md) as the only policy input. Core validates
and plans; a fixed trusted compiler renders a bounded artifact. Names never
become rule fragments, filenames, interface selectors, shell arguments or macros.
Use explicit stable IDs, semantic rule order and content-addressed policy identity.
No database/runtime dependency or generic plugin/native-command broker is selected.

The first profile owns the complete host PF configuration on an explicitly
prepared disposable gateway. Record an existing confirmed baseline and recovery
bundle before permitting the first apply. Reject unknown anchors, mutable foreign
tables, external PF writers, nonzero routing domains and HA/state-sync profiles.
Do not attempt to merge arbitrary native text or adopt a running appliance through
an observation endpoint. A later adoption/coexistence design is separate.

Zone/interface bindings and numeric routes/addresses are read dependencies.
M2 does not change them. Record their identity/configuration fingerprint in the
plan and repeat validation at activation. Policy revisions are content hashes;
authority epoch plus monotonic sequence detects replay/ABA even when identical
policy bytes recur. Native PF version, desired revision and observation generation
are different values and cannot substitute for one another.

Compilation starts with explicit deny and qualified control/anti-spoof profiles.
Stable labels trace generated rules to typed intent; deterministic output and
expansion limits precede native parsing. PF rule numbers are observations, not
policy object IDs. Optimizer effects, state creation, interface direction and
translation/filter ordering need independent native lowering tests.

## Alternatives and limitations

A cooperative anchor would reduce ownership but could not establish policy when
foreign rules/options/state management override it. Silent text import would
create ambiguous recovery ownership. Both are deferred rather than advertised
as supported first-profile behavior. An application lock cannot stop an external
root PF writer: exclusive ownership is a deployment condition, pre/post drift
checks detect observed conflicts, and undetected privileged races remain outside
that guarantee. Unexpected drift during an armed change invalidates confirmation
and triggers the declared recovery policy; never bless it as the candidate.

Native background: [PF rule/state/translation semantics](https://man.openbsd.org/OpenBSD-7.9/pf.conf.5).
Existing states can be matched before rule evaluation; translation and filtering
must be tested together. This source constrains the design but does not qualify
Arxwall's future compiler or ownership detector.
