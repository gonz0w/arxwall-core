# ADR 0023: service health requires named functional evidence

Status: Design reviewed in [Core PR #80](https://github.com/gonz0w/arxwall-core/pull/80) (merged 2026-10-15). Date: 2026-10-15.
Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42).
Related: [service-health packet](../milestones/M1/service-health/README.md),
[engineering design](../milestones/M1/service-health/EDD.md),
[Test Design](../milestones/M1/service-health/TDD.md),
[ADR 0022](0022-base-service-presence.md).

## Problem

M1 advertises base-service health, but the current reviewed slice establishes
only accounting-name process presence. A live process can be unable to serve
requests; an absent optional daemon may be intentional. Generic "healthy" badges
would hide those differences. Local control tools also have differing authority,
data exposure and mutation capabilities; running them all as root would expand
the firewall's attack surface merely to populate a dashboard.

## Proposed decision

Keep process presence, configured intent, named local functional checks and
end-to-end service behavior separate. Preserve the current services v1 contract
and its unknown health/enablement values. Add no aggregate health rule or
inference that zero stopped/zombie name matches means healthy.

Research the fixed ntpd synchronization status read first. A daemon's valid
report that its clock is synchronized supports that named predicate only. It
does not independently establish clock accuracy, upstream trust, NTP serving,
or the health of other services. A valid unsynchronized report is a check result;
collection refusal, failure and stale evidence are separate states.

Before implementing this check, establish its exact native authority/format
through the bounded experiment and review a specific privilege design, contract
and Test Design. Prefer a demonstrated unprivileged fixed read. If privilege is
necessary, require an independently reviewed narrow boundary, rather than adding
Core to control groups, changing daemon socket permissions or exposing a general
root command runner. This ADR does not select or implement that boundary.

Preserve the single scheduler and total generation deadline. HTTP, CLI and
Console consume cached evidence only. No network probe, service control, rc
script, arbitrary target, key/configuration read or automatic remediation is
included. All experiments use owned isolated disposable systems. No runtime
dependency is added by this proposal.

## Alternatives and consequences

Process presence is useful and already available, but is insufficient functional
evidence. `rcctl check` invokes daemon scripts; configured enablement is intent,
not proof that a function works. See the
[OpenBSD 7.9 rcctl manual](https://man.openbsd.org/OpenBSD-7.9/rcctl.8).
Active protocol probes may eventually establish externally visible behavior,
but can write logs, allocate state/leases and contact unintended systems. They
require separate target, side-effect, credential and traffic budgets.

A staged collection of named checks means some services remain explicitly
unknown while secure native access is investigated. This is preferable to
granting broad control authority or claiming a uniform health concept that
the evidence cannot support. It does not reduce M1 requirements: Core #42 and
the parent milestone remain open, and scope changes need an explicit reviewed
maintainer decision. Proposal review, primitive research, implementation and
native independent acceptance are distinct gates.

The later [ADR 0024](0024-ntpd-status-read-boundary.md),
[exact contract](../contracts/service-checks-v1.md) and
[implementation Test Design](../milestones/M1/service-health/ntpd-TDD.md) propose
that specific ntpd product decision together after the merged research. They
require their own review and do not inherit approval from this earlier ADR.
