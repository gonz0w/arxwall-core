# Counter history API v1

Status: Proposed implemented component contract. Date: 2026-10-09.
Related: [management v1](management-v1.md),
[ADR 0012](../adr/0012-history-management.md),
[Test Design](../milestones/M1/history-management-TDD.md).

`GET /api/v1/observations/current/history?interface=em0` reads the shared cache
with existing backend bearer authority. Optional `generation` selects an exact
retained ID. Interface is a cache lookup, never a native executable/path/argument.
No native operation runs on this read. Status's `implemented.counter_history`
is true for implemented transport, independently of native collection success.

## Selectors and errors

Require exactly one nonempty interface, at most 256 UTF-8 bytes, with no control
characters. Encoded queries cap at 512 bytes, including optional canonical
generation. Reject repeated or unrecognized selector fields, empty or invalid
values and pagination selectors with 400 invalid_query. There is no pagination,
retry, implicit name choice or
generation fallback. Existing exact-method/body/Host/Origin/browser-header,
credential, admission, deadline and 2 MiB response protections apply.

Errors use fixed text without request or internal-error reflection:

| HTTP/code | Meaning |
|---|---|
| 503 observation_pending | No generation published |
| 410 generation_expired | Exact ID evicted or from another cache context |
| 404 interface_not_observed | No observed name in the selected history window |
| 503 observation_unavailable | Unexpected cache failure |

Expired generation takes precedence over name absence. Failed initial reads do
not invent an interface, totals or zero traffic.

## Response and absence

Root: version=1, observation, interfaces, counters, history. Observation and
interface/counter section metadata follow management v1. Section count describes
inventory objects, not samples. Freshness/health are read-time projections;
selected facts and samples remain stable. History-specific name/union validation
failures appear in sample statuses without relabeling the inventory section.

History fields: interface (selected name), max_samples (integer 360),
window_seconds (integer 3600), samples (array of 1–360 points). At most the last
360 generation frames are considered, then clipped to an inclusive hour ending
at observation.completed. Refresh frequency, failures, churn or clock changes
can shorten coverage. This is an upper bound, not a promised full hour.

Samples are ordered by source generation sequence; later publications cannot
enter an older selected view. Each point has:

| Fields | Types/meaning |
|---|---|
| generation | Opaque source ID in the selected cache context |
| counter_status, interface_status | Native attempt status or conservative history validation failure |
| counter_started, counter_completed | Counter attempt interval, UTC RFC3339 with optional nanoseconds |
| interface_started, interface_completed | Separately recorded identity attempt interval |
| continuity | baseline, continuous, counter-reset, identity-changed, timing-gap, identity-unavailable, counter-unavailable or interface-missing |
| totals | Null or received_bytes/sent_bytes as canonical uint64 decimal strings |
| identity | Null or numeric index/mtu/routing_domain/flags observation clues |
| delta | Null or received_bytes/sent_bytes/elapsed_ns as canonical uint64 decimal strings |

Only a new successful counter attempt supplies totals. Failed counters have null
totals/delta; retained stale facts never become new points. Identity uncertainty
can preserve raw totals while suppressing delta. Genuine zero is string "0".
Missing frames after the name's first observed point are explicit gaps. Absence
throughout the selected window gives 404 rather than an invented empty series.

Continuous points require matching observed identity, nonoverlapping counter
intervals, positive completion separation no greater than thirty seconds, and
nondecreasing totals. Subtraction and elapsed nanoseconds are exact. First points
have no delta; no slope crosses an excluded frame. Recovery establishes a new
baseline. Consumers may estimate bytes per second but must not bridge nulls or
unknown future continuity/status values.

Identity clues cannot prove lifetime: unobserved recreation with reused clues
and nondecreasing totals can be indistinguishable. Native reads are not atomic.
Wall-clock adjustments can distort rates; obvious backward/overlapping/long
intervals break continuity. Future-dated frames are excluded. These are observed
counter differences, not physically exact throughput.

Window membership compares wall timestamps, including when internal publication
times retain Go monotonic readings. A backward step can exclude earlier
generations; restoring wall time can make those exact frames eligible again.
This does not change monotonic scheduling, command deadlines or rate limits.

[Examples](history-v1-examples.json) are explicitly synthetic, with no credentials.
They do not prove induced native reset/recreation behavior.

## CLI

```sh
arxwallctl --state-dir /absolute/private/state --endpoint 127.0.0.1:8181 \
  --interface em0 --generation CONTEXT.SEQUENCE history
```

Omit generation for current. Flags precede the operation. Interface belongs only
to history; limit/cursor are invalid for it. The CLI outputs one original bounded
JSON response, preserving strings/nulls/errors, with nonzero exit on API refusal.
It does not collect, retry, follow pages, bridge gaps or change generation.
