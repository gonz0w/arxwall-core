# Shared inventory generation cache

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [M1 engineering](../milestones/M1/EDD.md),
[cache Test Design](../milestones/M1/cache-TDD.md).

The unprivileged Core owner runs one internal Go scheduler. It collects ordinary
inventory immediately and every ten seconds, with a fifteen-second context.
Refresh admission uses a single buffered signal; requests while collecting join
that collection. A refresh racing a periodic tick joins the selected collection.
Cached reads execute no native operation. No HTTP handler, public wire contract,
service startup, or privileged PF client is introduced in this increment.

Each generation has a cryptographically random 128-bit cache context and a
monotonic sequence, collection start/completion, and independent section attempt
timestamps. Eight generations are retained. Exact-ID reads either return that
generation or an explicit expired error, including IDs from a previous process.
Before the first collection, reads report pending. A new cache starts empty; its
single-use scheduler cannot be restarted with old facts. Pagination and public
IDs are subsequent contract work; these internal Go types are not JSON promises.

Cache ownership requires deep copies of slices and optional scalar pointers.
The fixed collector transfers exclusive ownership of its result until publication
finishes. Callers receive their own copies and cannot mutate another reader's
facts. Before allocating retained copies, enforce 128 interfaces/counters, 1024
addresses, 4096 routes per family, and 256 bytes per selected string. These mirror
or exceed selected native field needs, not raw command-output budgets. Failed
sections cannot carry new facts. Unknown statuses, malformed timestamps, missing
successful facts, and nonzero routing tables are rejected explicitly.

Retain the last successful facts independently for each section. Latest attempt
status/times remain visible. At read time, facts are ready only when the latest
attempt succeeded and the facts are at most thirty seconds old; otherwise they
are stale. Without any successful facts the state is missing, alongside the
specific failure status. The projection includes an AsOf timestamp and does not
change generation identity, attempt times, or facts. Old facts remain explicitly
stale until the cache is destroyed; bounded generation retention prevents an
unbounded history. Successful empty lists and unknown optional values are retained
without replacing missing observations with zeroes.

On a deadline, sections completed before the deadline remain usable; late section
facts are discarded as timeout. Explicit shutdown discards the in-flight
candidate's new facts, retaining previous successes as stale. The scheduler owns
its worker until the collector returns. Cancellation does not launch replacement
goroutines or abandon child ownership. Native execution remains responsible for
subprocess cleanup. A collector that ignores cancellation delays shutdown; this
component does not claim hard real-time termination or process-wide containment.

Use only the Go standard library and the existing inventory component. Local
race tests exercise concurrent readers, refresh floods, immutable generations,
partial failure, aging, eviction, restart context, and canceled/deadline-bound
sources. Run the cross-built pure-Go synthetic lifecycle suite as nobody on the
disposable OpenBSD VM to qualify native scheduler behavior. That suite does not
execute the inventory collector or establish CGo integration, native collector
confinement, PF integration, forwarding, hardware performance, or full M1
acceptance. Counter history/reset/rate calculation remains a separate increment.
