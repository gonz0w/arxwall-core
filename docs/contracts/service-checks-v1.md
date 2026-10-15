# Named service checks v1

Status: Design reviewed in [Core PR83](https://github.com/gonz0w/arxwall-core/pull/83) (merged 2026-10-15). Runtime/native qualification is separate. Date: 2026-10-15.
Related: [management v1](management-v1.md),
[ADR 0024](../adr/0024-ntpd-status-read-boundary.md),
[Test Design](../milestones/M1/service-health/ntpd-TDD.md).
Vectors: [synthetic examples](service-checks-v1-examples.json).

## Operation and discovery

Authenticated `GET /api/v1/observations/current/service-checks` reads one cached
section. Apply management v1 authentication, authority, body, method, exact path
and error rules before cache access. Permit only optional exact `generation`.
Reject a trailing empty `?`, unknown/duplicate/empty selectors, separators,
pagination, check/service/target/PID/path/timeout selectors and request bodies.
No request opens a native socket, launches a process or schedules a check.

The new endpoint exists even when `--ntpd-status` is absent. This slice adds no
field to status, summary or services v1. Endpoint recognition and its fixed
check descriptor discover the implemented named check; availability comes from
section latest_status and freshness. An older Core returns authenticated 404
`not_found`; a new consumer shows “Service checks unavailable on this Core”,
without native fallback or converting services v1 presence into health. During
first collection the new resource returns 503 `observation_pending`; recognition
is known but no result exists. Expired generations return 410
`generation_expired`, with no current-generation fallback.

## Exact successful response

HTTP 200 body is exactly `{version,observation,section,scope,checks}`.
Version is integer 1; scope is always `local-daemon-report`. Observation and
section have management v1 fields, intervals and freshness semantics. `checks`
always contains exactly one object with exactly `{id,service,result}`:

- `id`: literal `ntpd.clock-synchronized`.
- `service`: literal `ntpd`, linking the accounting-name row without claiming
  process authentication, enablement or required intent.
- `result`: `satisfied`, `unsatisfied`, or `unknown`.

Satisfied means a complete valid local ntpd report contained synced=1;
unsatisfied means synced=0. Both are **ready collection results**. Neither
establishes independent clock correctness, accuracy, upstream trust, NTP
serving, configured enablement, network reachability or other service health.
No offset/stratum/peer counts/names/configuration/socket/PID/UID/raw diagnostics
or appliance-wide health field is exposed.

| Evidence | Required section and result |
|---|---|
| Complete valid report | latest_status ready; count 1; successful fact interval equals this attempt; satisfied or unsatisfied |
| No successful report yet | state missing; count and fact times null; result unknown; fixed descriptor still present |
| Failed later attempt | latest_status records failure; state stale; count 1; retain exact prior result and original fact interval |
| Successful facts older than 30 seconds, read time before fact completion, or later failed attempt | state stale, including a retained satisfied result; never refresh timestamps on read |
| Unconfigured | latest_status not-collected; missing/unknown with no prior facts |
| Unsupported native profile/build | latest_status unsupported; missing/unknown with no prior facts |

As in management v1, ready freshness requires latest_status ready and read time
at most 30 seconds after successful completion, inclusive. A stale unsatisfied
result is an old report, not evidence of current failure. A missing result cannot
be satisfied/unsatisfied. A known result cannot have missing fact times/count.
Count measures known named predicates (one or null), not descriptor array length,
processes, peers or alarms. No partial rows or empty successful checks are valid.
Adding another check requires its own boundary/contract review; do not append
independently timed checks under this single section without defining their
separate evidence semantics and any required API version change.

## Failures, clients and bounds

For published generations, every collection failure returns HTTP 200 with the
section's established status, stale/missing evidence and fixed descriptor. Status
values retain management v1's ready/unsupported/permission-denied/timeout/
malformed-output/limit-exceeded/native-error/canceled/not-collected. The
[ADR error mapping](../adr/0024-ntpd-status-read-boundary.md) distinguishes errors
the Core client can actually observe. Native ntpd absence or helper fail-stop
does not become disabled, unsatisfied, not-applicable or a richer fabricated errno.
It may appear as native-error because the helper sends no successful frame.
Unknown future status/result values must render unavailable rather than green.

The optional generation is selected once and copied under the existing cache
lock; the check and its fact/attempt intervals come from that immutable
generation. Read-time as_of/collecting/stopped/freshness may change. Retain eight
generations; restart changes context and expires old IDs. Existing services v1
health and enabled remain literal unknown, including when this check is satisfied.

CLI `arxwallctl --state-dir ABS service-checks` permits only its optional
exact generation selector and ordinary common transport flags. It prints the
original public JSON once; unsupported/new-resource errors are not retried or
replaced. Pagination and native-check flags are invalid. Follow existing CLI exit
semantics: a valid HTTP 200 unsatisfied/missing/stale body is a successful read,
not an alarm exit code; API/transport errors retain their ordinary failure exit.

Console labels the predicate **“ntpd reports clock synchronized”** and its scope
**“Local daemon report”**. Show collection status, freshness, latest attempt and
successful fact time separately. Use “Reported synchronized”, “Reported
unsynchronized” or “Unknown”; prepend “Stale” for retained evidence. A failure
message must not hide the last successful report's original time. Optional local
absence creates no appliance alarm. Refresh uses only existing shared refresh;
no per-check control or remediation. Console changes need their own repository PR.

Existing management connection/handler/authentication/refresh/query/response
limits apply. This check is constant cardinality, one sub-second helper read per
generation, at most one shared collector, without a second timer/worker. See the
ADR for the fixed one-second client budget, helper rate/deadline and explicit
starvation behavior. These bounds are policy, not native performance evidence.

The vectors are synthetic specification examples. They do not qualify a runtime,
native synchronized state, privileges, preservation, consumers or M1 acceptance.

## Scoped runtime checkpoint

[Core PR #84](https://github.com/gonz0w/arxwall-core/pull/84) implements the
reviewed reader/client/cache/API/CLI boundary together. The [native component
receipt](../research/M1/ntpd-status-component-2026-10-15.md) records the exact executed
signed candidate, passing selected cases, four unqualified earlier attempts and
explicit gaps. This does not complete every Test Design row, independent
Conformance/Console, installed-service/forwarding/resource qualification or M1.
