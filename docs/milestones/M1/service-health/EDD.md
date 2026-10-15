# Service-health engineering and native research gate

Status: Design reviewed in [Core PR #80](https://github.com/gonz0w/arxwall-core/pull/80) (merged 2026-10-15). Date: 2026-10-15.
Related: [requirements and scope](README.md), [Test Design](TDD.md),
[ADR 0023](../../../adr/0023-service-health-evidence.md),
[existing service contract](../../../contracts/services-v1.md).

## Trust boundaries and evidence

Retain the existing non-root Core, separate Console and shared collection/cache.
No request handler, CLI command or template launches a native command. A future
check has a compiled fixed operation identity, fixed arguments and a bounded
typed result. Callers cannot choose a daemon, socket, interface, hostname, query,
PID, executable or timeout. This proposal grants no new operation to either PF
helper; PF and service-control capabilities must not be combined by convenience.

Treat a native daemon's reply as untrusted input, even when its peer identity is
verified. Authenticate the reply's source as far as the selected OS interface
allows, bound its framing, and expose only selected typed facts. Endpoint/path
presence and an accounting-name match cannot authenticate an answering daemon.
Do not publish raw command text, peer addresses, configured names, process IDs,
control-socket metadata, diagnostics or secrets.

Functional evidence has three independent dimensions:

| Dimension | Meaning and required handling |
|---|---|
| Collection | Exact attempted interval and ready/unsupported/permission-denied/timeout/malformed-output/limit-exceeded/native-error/canceled status, using established section semantics. No text matching of arbitrary stderr to infer permission or absence. |
| Check result | Satisfied or unsatisfied only after a complete valid report for a named predicate. Otherwise unknown. Local synchronization is a predicate, not an appliance or daemon-wide health verdict. |
| Freshness | Existing generation pinning, original fact interval, stale retention and missing facts. Old satisfied evidence after a failed read must display stale and cannot become current success. |

Configured enablement and whether a check is required remain unknown without a
reviewed intent source. Do not emit "not applicable" from mere absence. Counts
of stopped/zombie name matches remain process evidence in services v1 and cannot
be translated into an authenticated daemon-wide failure.

## Fixed ntpd primitive experiment

Run only inside the existing owned isolated disposable OpenBSD qualification VM.
Start from a recorded pinned base and signed source closure. Inspect the exact
native `/usr/sbin/ntpctl`, its manual and matching release source, dependencies,
and relevant libc/socket interfaces. The upstream
[control implementation](https://github.com/openbsd/src/blob/master/usr.sbin/ntpd/control.c)
is a research lead for socket setup and status dispatch; moving upstream source
is not evidence of the 7.9 guest's exact behavior or authority.

1. Observe the existing socket using fixed native metadata reads. Require
   complete bounded results; retain raw ownership/path/process data privately.
   Establish owner, group, mode, object type, safe path ancestry, endpoint
   replacement behavior and which identity answers. Record whether native peer
   credentials can authenticate that expected identity. Do not change metadata.
2. Execute only the exact fixed status command under the actual proposed
   unprivileged collector identity, empty stdin and the runner's clean locale/
   environment. Independently observe real/effective/saved UID/GID and groups.
   No inherited privileged groups or descriptor may explain successful access.
3. If denied, a separately owned root research invocation may compare the same
   fixed status read. Record the identities separately. Root success does not
   qualify the unprivileged path. If the existing daemon/socket is absent, record
   that limitation; do not install, start or enable ntpd to turn it into success.
4. Establish actual success/failure exit and output behavior, including complete
   newline framing, supported status grammar and all optional lines. Distinguish
   valid unsynchronized state from a refused/absent/unresponsive endpoint.
   Where the command conflates native failures in exit/text, report native-error
   rather than promising a richer errno classification it cannot establish.
5. Compare a valid report with an independently implemented bounded native
   status observer against the same endpoint, with before/after bracketing for
   changing state. Do not accept Core's parser or an echoed test vector as the
   oracle. Record unavailable states as unexecuted; do not force synchronization,
   change time or contact public NTP/DNS/HTTPS services for the experiment.
6. Apply command, timeout, malformed, noisy, failed-exit and cleanup cases only
   to separately owned synthetic fixtures. Keep these results explicitly
   synthetic. A fake socket is not native ntpd functional evidence.

The experiment reads an already running local daemon only. It cannot isolate
all of that daemon's unrelated background network/time activity. Record any
observed preservation failure and keep the run unqualified; never disable
preservation checks or adjust the clock/configuration to make them pass.

For this proposed research, use one sequential owned command, a three-second
deadline, combined stdout/stderr cap 64 KiB, 4,096 bytes per line and at most
64 lines. These are proposed admission limits to validate against actual output,
not measured product support. Refuse incomplete, unknown, duplicate/conflicting,
overflowing, non-finite, control-bearing or oversized output with no facts.
Enforce bounded kill/reap of owned command handles/groups only; IDs discovered
in observations never authorize signals. If cleanup cannot be established,
fail the experiment and tear down the owned VM; publish no successful result.

## Required decision after research

The [scoped native authority/capture finding](../../../research/M1/ntpd-authority-research-2026-10-15.md)
demonstrates root access and collector denial on its identified fixture. Keep
functional health unavailable through the unprivileged fixed utility on that
profile; no broader privilege or helper is approved by the finding. Matching
source/grammar, independent status decoding and an exact product boundary/
contract review remain required before selecting a functional collector.
The subsequent [release-pinned protocol research](../../../research/M1/ntpd-status-protocol-research-2026-10-15.md)
demonstrates a root-opened connection used only after permanent UID/GID drop and
stdio pledge, with independent unsynchronized status agreement. A future narrow
worker may be proposed on that basis, but this adds no approved helper or public
contract. Do not pass the raw ntpd control descriptor to Core; keep fixed native
request/validation inside the separately reviewed boundary and expose only
bounded typed results.

Choose one of the following in an identified review before product code:

- A demonstrated unprivileged fixed command through the existing runner, with
  exact output/exit mapping and tested privilege/confinement requirements.
- A separately designed fixed native read boundary if access needs privilege.
  Specify caller and daemon peer authentication, operation/frame/descriptor
  admission, fixed endpoint, deadline, cleanup, privilege drop and confinement;
  reject every write/control operation. Compare a minimal direct native reader
  with a fixed utility, including their native dependencies and ABI/format risks.
- Leave the check unavailable if neither design meets the security/resource
  requirements. Preserve honest unknown results and the outstanding acceptance
  gap; do not fall back to process presence or broader permissions.

Direct control-socket access by Core, a general command broker, sudo/doas rules,
mode changes, rc.d execution and new root Go code are not selected alternatives.
No claim that every base control tool is safe follows from a status subcommand:
[rcctl](https://man.openbsd.org/OpenBSD-7.9/rcctl.8),
[ikectl](https://man.openbsd.org/OpenBSD-7.9/ikectl.8) and
[relayctl](https://man.openbsd.org/OpenBSD-7.9/relayctl.8) also provide control
operations. Every later check needs its own fixed admission and authority review.

## Contract and scheduling gates

Keep services v1 and existing summary/status bodies unchanged. Before a new
resource is implemented, review its exact path/method, schema/types, fixed check
IDs and service mapping, capability discovery, errors, pending/missing/stale/
unsupported states, generation selector and synthetic vectors. Specify old-Core
unknown-resource behavior and old-client compatibility. Define CLI behavior and
Console labels through this public resource. The semantic model above is not a
wire contract and authorizes no endpoint addition.

A future collector must fit the existing one-worker, 10-second scheduler and
15-second total generation deadline without overlapping work or increasing the
budget per check. Assign an explicit sub-budget, maximum output/result size and
ordering before implementation; test late-check starvation and cancellation.
One successful result proves only its named predicate at its fact interval.
Before implementation, decide whether other checks can still execute after a
failure and how their individual missing/stale facts are represented.

No retry, remote fallback, state-changing self-test or automatic remediation is
authorized. Failed health collection must not restart a service, clear PF state,
change configuration or interrupt forwarding. Native workload/CPU/RSS/p95 and
appliance qualification remain measured acceptance work, not consequences of a
small reply or a successful parser test.

## Reviewed exact product decision

The subsequent [ADR 0024](../../../adr/0024-ntpd-status-read-boundary.md) selects
a root-started, permanently dropped single C reader with a retained
native connection, fixed caller admission and explicit fail-stop recovery.
[Service checks v1](../../../contracts/service-checks-v1.md) and the
[implementation Test Design](ntpd-TDD.md) fix its public semantics, private
protocol, sub-budgets, ordering, error mapping and remaining native gates.
This later decision was reviewed in merged
[Core PR #83](https://github.com/gonz0w/arxwall-core/pull/83), separately from
PR80's interpretation model. The grouped runtime implementation is under review
in [Core PR #84](https://github.com/gonz0w/arxwall-core/pull/84). The
[scoped native receipt](../../../research/M1/ntpd-status-component-2026-10-15.md)
records selected runtime/fault gates and remaining acceptance at its exact
executed candidate. Root reconnect parents, generic service brokers
and raw native FD handoff remain excluded.
