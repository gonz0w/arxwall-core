# Base-service observation implementation packet

Status: Design reviewed in [Core PR75](https://github.com/gonz0w/arxwall-core/pull/75) (merged 2026-10-10). Owner: Cam. Date: 2026-10-10.
Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42), with
[design review #73](https://github.com/gonz0w/arxwall-core/issues/73) and
[runtime delivery #74](https://github.com/gonz0w/arxwall-core/issues/74).
Related: [M1 PRD](../PRD.md), [M1 EDD](../EDD.md),
[ADR 0022](../../../adr/0022-base-service-presence.md),
[reviewed contract](../../../contracts/services-v1.md).

This packet defines the reviewed passive local process-presence slice. Runtime
implementation follows in Core #74;
[native primitive evidence](../../../research/M1/services-primitive-2026-10-10.md)
qualifies only its identified research candidate. Full service health remains a
larger outcome than this slice and must not be silently declared complete.

## Product requirements and exact scope

| ID | Requirement |
|---|---|
| SVC-001 | Report a fixed allowlist of local OpenBSD base accounting names, with bounded total, stopped and zombie process counts. |
| SVC-002 | Show process presence separately from configured enablement and functional health; both latter values are unknown. |
| SVC-003 | Use one bounded unprivileged collection per cache generation; no reads or service writes in HTTP/CLI/Console requests. |
| SVC-004 | Preserve latest attempt, retained facts, timestamps, freshness and failure status. A failed/truncated read never establishes absence. |
| SVC-005 | Expose one authenticated generation-pinned public endpoint and one CLI operation without changing existing response shapes. |
| SVC-006 | Reject arbitrary commands, names, PIDs, health probes and mutations. Keep raw process data private and discard it after aggregation. |

Traceability: M1-001–M1-005, M1-007, M1-009; EW-005, EW-009, EW-010, EW-014.
See [Test Design](TDD.md) for behavioral/native gates.

| Accounting name / public name | Administrative context |
|---|---|
| dhcpd | IPv4 DHCP server |
| iked | IKEv2 VPN |
| nsd | Authoritative DNS |
| ntpd | Time synchronization |
| rad | IPv6 router advertisements |
| relayd | Native relay/reverse proxy |
| slaacd | IPv6 address configuration |
| sshd | Management SSH |
| syslogd | System logging |
| unbound | Recursive validating DNS |
| unwind | Local validating resolver |
| dhcpleased | IPv4 DHCP client |

Publish rows in ASCII name order. Matching is exact accounting name, across all
visible UIDs and routing tables. Network metadata's table zero does not narrow
this host-wide process scope. Wire scope explicitly says `host-process-names`.
All names are optional from this observer's perspective; it has no configuration
intent. There is no overall services-healthy flag, no alert on absence alone and
no inference about a remote Pi-hole/DNS system. Existing PF observations remain
the source for PF facts; PF, CARP, pfsync and WireGuard are not daemon rows.
Routing daemons and third-party applications require an explicit later scope PR.

## Collection and interpretation

Use the existing non-root OpenBSD 7.9 AMD64 profile gate and runner, with a
sixth fixed read after the existing network reads: `/bin/ps`, arguments `-A`,
`-o`, `state=,ucomm=`. No shell, inherited user environment, stdin or caller
parameter. Command deadline 3 seconds, combined output 4 MiB, shared generation
deadline 15 seconds, one worker and coalesced refresh. Root/unsupported profile
and failed OS identification produce no service facts. The new read cannot
extend the generation budget or run in a goroutine left behind after timeout.

Parser bounds: 16,384 records, 4,096 bytes per line, 4 MiB total, 12 output rows.
Require complete newline-terminated output and a valid state token followed by
an accounting-name remainder. Accept arbitrary bounded printable nonallowlisted
name remainders (including spaces/escaped text) without interpreting them as
multiple fields; do not publish them. Reject controls except line terminators
and formatting whitespace. Validate state first character `D/I/R/S/T/Z` and
documented suffix flags `+<>cEKNpsUuVX`, optionally one terminal `/` plus decimal
CPU number; unfamiliar syntax fails the section. Blank output/lines are malformed
on an identified running host. Exceeding any bound discards the entire attempt.
Count every matched record, including stopped/zombie entries. Counts satisfy
`stopped + zombie <= observed <= scanned <= 16384`; scans include nonallowlisted
processes. Do not publish the scan count or native name list. A result contains
exactly 12 rows, including zero counts after a successful complete read.

The runner's output cap bounds captured bytes, not ps's internal memory. Its
existing cancellation/reaping constraints remain; kernel-uninterruptible child
containment and sustained-load/resource evidence are separate outstanding gates.
No wider privilege or confinement claim follows from this packet. Inspect exact
`/bin/ps` provenance and dependencies during native qualification; fail closed
when the profile/format changes. No preflight per-service executable or config
lookup, account database lookup, user-configured probe or new helper operation.

## Cache and consumer integration

Add one independently timestamped service section with deep-copy ownership,
bounded row/name/count validation and deadline projection. It follows the
existing 10-second scheduler, 30-second freshness and eight retained generations.
Latest failures retain only the previous successful facts as stale; a failure
with no prior facts yields missing. It does not invalidate other sections or
invent fresh zero counts. Generation pinning/expiration follow management v1.

Implement [services v1](../../../contracts/services-v1.md) and its synthetic
vectors before Console/Conformance consumers. Leave status and current-summary
response shapes unchanged; old Core returns the existing authenticated unknown
resource response. CLI `services` emits one original response, without retries
or pagination. A later Console uses semantic tables, explicit unknown health,
source times and missing/stale indicators; no green health badge from presence.

## Delivery sequence and remaining gates

1. Review this packet, ADR, public shape/vectors and dated primitive evidence.
2. Core implements collector/cache/API/CLI with denial, bounds, ownership,
   stale/pinning and cancellation tests; qualify an exact signed native candidate.
3. [Conformance #31](https://github.com/gonz0w/arxwall-conformance/issues/31)
   independently derives counts/absence/failure cases and verifies
   public reads against identified native candidates, with no private imports.
4. [Console #29](https://github.com/gonz0w/arxwall-console/issues/29) adds accessible
   full-page/fragment presentation through the public
   contract, including explicit unsupported/missing/stale and unknown health.

Packet review cleared the Core #74 implementation dependency. Primitive research is not an API,
cache or application resource test. M1 forwarding continuity, production
confinement, hardware and appliance cutover remain separate. If M1's advertised
base-service health requirement needs active functional health/enablement, a
further reviewed contract/test packet is required; closing presence work alone
cannot close Core #42 or M1.

The [functional-health proposal](../service-health/README.md) now records the
cross-service evidence model and bounded next research action under Core #42.
It is proposed separately from this reviewed presence packet and changes none
of its contract, implementation or native qualification claims.

The [Core runtime receipt](../../../research/M1/service-observations-2026-10-10.md)
records the exact signed collector/cache/API/CLI candidate, actual component
checks, failed test-harness attempts and remaining acceptance. Independent
Conformance, Console and full M1 gates remain separate.
