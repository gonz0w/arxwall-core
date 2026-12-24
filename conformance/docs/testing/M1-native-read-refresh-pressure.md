# Native pinned reads and refresh coalescing Test Design

Date: 2026-10-12. Status: implementation candidate for Conformance #67,
a bounded cross-repository child of Core #43. Related Conformance #15/#17 remain
open. Traceability: M1-002/003/005/007/008/009; LIMIT-01, FAIL-01,
CONTRACT-01, COUNTER-01, NOCHANGE-01, BUILD-01.

This extends the [history profile](M1-native-counter-command-failures.md) on the
owned disposable OpenBSD 7.9 AMD64 guest. Products remain read-only and unchanged.
The actual CGo Core, public API/CLI and compiled Console remain the subjects;
there are no product imports, hooks, new runtime dependencies or live lab changes.

## Independent command-start ledger

The fixed test-only native counter wrapper appends one atomic `C` byte before
its counter operation. Fixed route operations do not append. It opens only the
fixed jail ledger with O_APPEND/O_NOFOLLOW and verifies regular file, one link,
UID/GID 32767, mode 0600 and admitted prior size below 4,096 bytes. It records no
PID, timestamp, argument, native row or credential. The jail parent directory is
root-owned. Write/close failures invalidate execution. Root control never accepts
an arbitrary ledger path, event, descriptor or executable.

Before native builds, existing three command-output preflights must produce
exactly three ledger events. Wrong-user and extra-argument refusals cannot add
events; mode 0400 and a second hard link must refuse the counter invocation with
fixed no-output exit 83 and preserve all three events. The owned link is removed,
permissions restored and ledger emptied in a finally block. Its empty hash joins
the frozen jail fingerprint. The root reader uses O_NOFOLLOW, verifies file
metadata and reads at most 4,097 bytes; anything beyond 4,096 or other than C is
refused. Final teardown empties the owned ledger, verifies owner/mode/link/size,
removes the owned preflight link and requires the original fingerprint.

The ledger counts actual fixed counter command starts, not OS-wide processes or
arbitrary helper requests. Its event/count is an independent observable within
this explicit fixture; HTTP response text alone cannot establish collection.

## Concurrent phase

The original command-failure/retained-source series and its recovery finish before
this phase. The pressure burst and its later pinned-view comparisons therefore
cannot advance the earlier series' ready source anchor. Receipt order reflects
this composition; each phase retains its own exact source/gap/recovery guards.
Allow a fixed ten-second setup refill for the public six-token, 0.6-token/second
refresh allowance. A fixed delay alone can leave a scheduled tick due during
the timeout. Read the current generation, then use only GETs for up to 15 seconds
to observe its immediate successor idle in the same context. Reject a skipped
generation or a stopped owner. Only then capture the fresh independently
bracketed native source. This setup precedes the ledger count and mode change.
This is a controlled functional burst, not sustained limiter-exhaustion stress.
No source or active interval is substituted once the burst starts. Fixed failure
stages distinguish refill/source/idle/transition/admission/start/burst/final count.

After an independently bracketed ready history source, capture its pinned raw
page, observe the exact idle publication and briefly stop only the owned Core.
Verify expected UID/GID/stopped/childless state, read the ledger count, set the
fixed timeout mode and resume the same process. Issue one protected refresh;
observe both collecting=true with the unchanged publication and exactly one new
native counter event. The wrapper is actually stalled until Core's command
budget, rather than a synthetic sleeping HTTP handler.

Ten reader workers and three refresh workers start on a common barrier. Each
reader fetches the exact pinned history and raw counter page (20 GETs total).
Every returned history, status/source interval and raw fact must remain exact;
only ordinary read-time freshness projections are allowed. Every burst refresh must
return either 202/coalesced or an honest 429/refresh_throttled with bounded
positive canonical Retry-After, and at least one must be coalesced. A scheduled
response, unsupported/busy/error substitute, changed selected fact or no admitted
refresh fails. Throttling is part of the public contract and is never relabelled
as coalescing. Subsequent explicit checker refreshes honor at most two canonical
one/two-second Retry-After delays; malformed delays, other refusals, unknown
results or an exhausted retry budget remain failures. The active burst itself
never retries or substitutes an interval.

All 13 workers must finish within a two-second functional test deadline. After
the burst, the same publication must still be collecting and the ledger must
still show exactly one new counter start. Publication advancement, an extra
command, premature completion or a burst spanning multiple collections fails;
no retry chooses a more convenient collection. These functional timing bounds
are not p95, hardware or sustained performance evidence.

## Deadline, pinned facts and recovery

Observe exactly the next publication after the held command, with no additional
counter start. Its actual counter attempt must time out within the existing
2–6 second native allowance; exact retained source rows/fact metadata remain.
History must have the unchanged prefix plus exactly one adjacent timeout point,
available unchanged identity and null totals/delta. Owned child cleanup is
observed through the existing stopped/UID/GID/childless Core checks.

Recovery specifies timeout as its exact predecessor status. Restore only the
copied counter seam during the owned pause, independently bracket native counters,
select the exact first baseline/null delta, then exact continuous source
arithmetic without bridging failure. API/original-JSON CLI and compiled Console
full/fragment table/source/SVG compare pinned pre-pressure, failure, recovered and
continuous views after recovery so expensive view reads cannot interfere with
the transition. All previous history/read/PF checks remain mandatory.

Independent regressions reject malformed/oversized ledger events, false active
count/owner/publication state, scheduled or malformed throttle replies, changed
counter facts, fabricated first gaps and skipped baseline. A real local HTTP
fixture blocks all initial requests until all 13 arrive, proving worker overlap;
every valid GET/POST and false-result case is accounted for. Required foundation,
Go/race/seven bounded fuzz gates precede signed frozen native execution.

The widened receipt has 30 ordered checks, a distinct pressure kind and mandatory
ledger preflight/restoration gates. Historical 28-check receipts, even retagged,
cannot qualify it. Sanitized evidence names exact candidates, check counts and
preservation/source hashes, with failed attempts retained if any. Core startup
suites remain compiled-only; native component fuzz executes seed corpora only.

The composition also holds the owned idle/childless Core across the existing
interface-helper execute restoration and lower native bracket, then resumes that
same process. Exactly the first recovered identity baseline remains mandatory.
Additional denied-source CLI/Console comparisons occur after selecting recovery,
so those view reads cannot age the transition predecessor. Every prior semantic,
retained-source, appended-view and continuous-source assertion is preserved.

Full Core #43, Conformance #17 and M1 acceptance remain open. Wrong helper peers/
requests/descriptors, sustained/repeated concurrent stress, arbitrary orphan
cleanup, confinement/unsupported cases, RSS/CPU/p95 resource profiles, hardware,
external metering, remaining reset/identity/clock, forwarding-fault and browser/
accessibility qualification remain separate. No service is installed or enabled.
