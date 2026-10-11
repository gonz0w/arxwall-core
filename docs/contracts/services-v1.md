# Base-service process observations v1

Status: Design reviewed in [Core PR75](https://github.com/gonz0w/arxwall-core/pull/75);
Core #74 implements the runtime candidate. Native qualification is recorded
separately from design review: [component receipt](../research/M1/service-observations-2026-10-10.md).
Related: [management v1](management-v1.md),
[ADR 0022](../adr/0022-base-service-presence.md),
[service packet](../milestones/M1/services/README.md).
Vectors: [synthetic examples](services-v1-examples.json).

Authenticated `GET /api/v1/observations/current/services` returns one cached
service section. It permits only optional exact `generation`, using management
v1 authentication, authority, body/method/path and query rejection rules.
`limit`, `cursor`, name/PID/probe selectors, duplicate/unknown/empty query values or separators
are rejected before cache access. No request executes a native operation.
Pending returns 503 `observation_pending`, expired generation 410
`generation_expired`; other errors retain existing management v1 names/shape.
Unsupported/denied/failed collection with a published generation returns 200
with explicit section status and missing/stale facts. It never maps native
failure to an empty successful list.

Response is exactly `{version,observation,section,scope,items}`. Version is 1.
Observation and section use management v1 metadata/timestamp/freshness semantics.
`scope` is always `host-process-names`, even with missing facts. `items` is null
when facts are missing; then section count and successful-fact timestamps are
null. Otherwise count is 12 and items has exactly the packet's 12 allowlisted
names in ASCII order; no paging, extra/duplicate names or partial rows.

Each row is exactly `{name,presence,observed_processes,stopped_processes,
zombie_processes,enabled,health}`. Counts are JSON integers 0–16,384, with
`stopped_processes + zombie_processes <= observed_processes`. The sum of observed
counts across all rows is at most 16,384. Presence is `observed` if observed
count is positive, otherwise `not-observed`. Enabled and health are both literal
`unknown`. Presence includes stopped/zombie matches, and cannot assert a service
is responsive, genuine, enabled, configured correctly or enforcing policy.

No PIDs, UIDs, executable paths, arguments/environment, privilege-separated
role titles, raw native diagnostics, configurations or remote service names are
returned. An absent optional local daemon is not an overall health failure.
Stale rows describe their successful-fact interval, never the current attempt.

There is no addition to `/status` or the current-summary shape in this slice.
Existing consumers continue to use their current contracts. New consumers
handle an older Core's existing unknown resource response as unavailable. CLI
`arxwallctl ... services` accepts optional generation, rejects pagination flags
and returns one original JSON response without native reads/retries/fallback.
Presentation uses the label “Process observations” and explicitly unknown health
and enablement; presence is never converted into a green healthy badge.
