# Traffic history and accessible interval charts

Status: Implementation candidate. Date: 2026-10-09.
Related: [Test Design](../milestones/M1-TDD.md).

Consume Core's public history v1 contract independently, using bounded GETs with
required interface and optional exact generation. `/traffic` keeps the paginated
raw counters view; an explicit interface link opens history at that generation.
Interface selection does not implicitly select another name. Expiry/absence have
separate visible errors and never retry a newer generation. Loading current
history preserves the selected interface. Collection remains a separate bounded
POST; its existing redirect returns to the counter overview.

Keep uint64 totals/deltas/elapsed nanoseconds as canonical decimal strings.
Validate sample bounds, generation context/order, timestamps, nullable identities,
exact subtraction and positive nonoverlapping intervals no greater than thirty
seconds. Unknown additive statuses/continuity remain visible but never produce
estimates, including the interval after an unknown point. Known contradictory
continuous claims reject the response. Console never imports Core internals or
collects native counters.

Compute mean bytes/second with rational arithmetic; round only displayed rates
to two decimals. Floating point is restricted to approximate SVG positioning and
its labelled scale. Draw each valid interval as independent horizontal segments:
solid receive and dashed send, without connecting across any omitted interval.
True zero lies on the zero axis; no-data views show a clear notice instead of an
empty or fabricated chart. A bounded scrollable semantic table includes exact raw
values, estimated rates, statuses, UTC nanosecond intervals and source generations.
No chart library, script, tooltip interaction or JavaScript is required. Freshness
is available in a native details disclosure; chart text describes sampling limits,
wall-clock/non-atomic uncertainty and retained-window coverage.

Use the existing BSD Classic CSS and light/dark tokens, keyboard-focusable chart
and table regions, and escaped templates. Synthetic API and browser fixtures do
not establish native inventory-to-chart, forwarding, full accessibility or hardware
performance acceptance. Independent history conformance and HTMX remain next work.
