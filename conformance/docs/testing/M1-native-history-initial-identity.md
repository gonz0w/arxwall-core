# Native history startup without identity Test Design

Date: 2026-10-12. Status: Implementation candidate for Conformance #57.
Traceability: M1-002/003/005/008/009; COUNTER-01, FAIL-01, CONTRACT-01,
NOCHANGE-01, RESTART-01 and BUILD-01; parent Conformance #15.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[retained-identity fixture](M1-native-history-identity.md).

`make native-history` adds three startup-identity checks after the retained
inventory profile. All fifteen named checks and a wider exact receipt kind are
required. Historical twelve-check receipts retain their original candidates;
they cannot qualify first-publication behavior. No product behavior changes.

## Owned fixture and independent oracles

After stopping/reaping the preceding Core and Console and verifying listener
cleanup, create a new owner-only state directory in the owned private jail.
Initialize a separate credential and start a fresh Core with a new cache context.
Before launching it, deny execute permission only on the copied real ifconfig
and take the lower independent getifaddrs counter bracket. Original guest tools,
interfaces, counters, clock and configuration are untouched. Core, CLI, Console
and kernel reads run as UID/GID 32767 with no supplementary groups.

Wait for a completed publication, then explicitly select sequence one in the
new context. Its counter interval and complete source set must fit the lower/
upper kernel bracket. This prevents a later apparently valid point from hiding
startup failure. Interface metadata must be missing/permission-denied, with null
successful fact times/count and null page total/items rather than an invented
zero-row successful inventory. History lo0 is observed through actual ready
counters, with exact raw totals/interval, null identity/delta and explicit
identity-unavailable continuity. A never-observed selector remains 404; the old
Core's generation is 410, without context fallback.

The repeated denied generation has its own native counter bracket. Every startup
sample must begin at sequence one, remain adjacent in the same context, preserve
the complete original prefix and carry honest totals and identity gaps. Each
point's exact public history/counter/interface sources and API/CLI/compiled
Console full/fragment tables, source links and SVG segments must agree. These
intermediate sources are public-view oracles; kernel brackets cover the exact
first and selected repeated generations, not each intermediate periodic point.

Before recovery, require the public collector idle and validate its current
startup window. Take the lower counter bracket before restoring copied execute
permission. Select the exact next publication, with fresh identity, native
counters, baseline continuity and null delta. The next selected ready generation
gets its own bracket. Every pair after that baseline through the selected
recovery must have exact nonnegative source differences and elapsed nanoseconds.
No slope can bridge the missing identity, and old startup/recovery views remain
pinned. Ready sections may age to stale as read-time freshness changes; failed
attempts cannot be relabelled ready.

## Regressions and mandatory gates

Independent wire regressions reject invented counts/fact times/empty-success
inventory, absent mandatory nullable fields, retained or fabricated identity,
dropped sequence-one/intermediate gaps, borrowed contexts, changed prefixes,
wrong counter values/intervals, skipped first baseline and retroactive identity
invention. Genuine zero is an explicitly synthetic vector, separate from actual
native totals.

Require clean signed frozen three-repository committed/current source closure;
every named component Test/Fuzz seed, ordinary read, aggregate PF and fifteen
history checks; native preflights and authority refusals; unchanged original/
copied image hashes; both copied execute permissions restored to 0555; netstat
fixture mode native; both Core/Console process/listener cleanups; removal of the
new state directory and old jail credential; five preservation comparisons;
bootstrap refusal; VM teardown, immutable baseline and source-input gates.
Host foundation/build/Go/race/bounded-fuzz gates must pass. Failed native attempts
remain bound to their executed revisions. Export only fixed names/counts/hashes,
not inventories, counter totals, process rows or credentials. Core startup
suites are compiled only; native component fuzz runs seed corpora.

This qualifies selected lo0 startup with failed identity reads and successful
native counters. It does not induce native counter reset, interface recreation/
identity changes, backward/overlapping clock adjustment, forwarding under these
failures, browser/accessibility, sustained resources or full M1. Kernel brackets
are not an external wire meter, atomic snapshot or proof of interface lifetime.
No product injection selector, new runtime dependency, persistent service or live
lab change is introduced. Parent #15 remains open.
