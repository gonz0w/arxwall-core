# ADR 0022: bounded base-service process presence

Status: Design reviewed in [Core PR75](https://github.com/gonz0w/arxwall-core/pull/75) (merged 2026-10-10). Date: 2026-10-10.
Related: [M1 service packet](../milestones/M1/services/README.md),
[inventory boundary](0006-unprivileged-inventory.md),
[public contract proposal](../contracts/services-v1.md).

## Problem and proposed decision

An administrator needs evidence about local base daemons without granting the
observation path service-control authority. `rcctl check` invokes rc.d scripts;
`rcctl get ... status` describes configured enablement. Neither is an acceptable
shortcut to a passive, trustworthy functional-health assertion. See the
[OpenBSD 7.9 rcctl manual](https://man.openbsd.org/OpenBSD-7.9/rcctl.8).

Propose one fixed `/bin/ps -A -o state=,ucomm=` read using the existing unprivileged
inventory runner, its clean environment, deadlines, output limits and owned-child
cleanup. Select only the 12 accounting names in the packet. No caller chooses a
command, path, name, PID or probe. No rc scripts, configuration evaluation,
signals to observed processes, sockets, DNS queries, control sockets or new root
helper operation. Child cleanup may signal only the runner's owned command group.

`ucomm` is the accounting name; `state` distinguishes stopped and zombie entries.
See [ps(1)](https://man.openbsd.org/OpenBSD-7.9/ps.1). Matching names are evidence
of matching processes, not authenticated executable identity, service readiness
or policy enforcement. A renamed executable can impersonate a name. Multiple
privilege-separated processes do not mean multiple configured service instances.
Report that limitation, and keep health and enablement explicitly unknown.

Use the existing cache generation/freshness model. Native errors publish no new
counts or absence claims; retained facts are stale with their own read interval.
Optional local daemon absence is not an appliance fault. A separate DNS server
can be perfectly valid and remains outside this local observation scope.

## Alternatives and consequences

Direct `KERN_PROC` through libc can avoid process execution and binary/text format
handling, but adds an ABI binding and kernel-buffer sizing/race policy. It remains
an independent research oracle for this slice; it is not introduced into Core.
The [sysctl manual](https://man.openbsd.org/OpenBSD-7.9/sysctl.2) specifies process
records and potentially partial output on insufficient space. A partial snapshot
must never be used to assert absence. The native experiment checks that case.

Parsing rc configuration without shell execution could later establish intended
enablement, but would need its own exact file/grammar/security contract. Active
health probes need per-service budgets and side-effect review. An authenticated
service manager can later supply identity and intent. These are separate designs;
process-name evidence cannot substitute for them.

The new endpoint is opt-in to consumers, with no new summary/status fields in
this slice. Existing v1 consumers permit additive fields; leaving these shapes
unchanged keeps this slice small. A later summary flag needs its own contract and
consumer compatibility checks. No new runtime
dependency is proposed. This ADR does not approve confinement/production packaging,
functional health, appliance support or the complete M1 gate.
