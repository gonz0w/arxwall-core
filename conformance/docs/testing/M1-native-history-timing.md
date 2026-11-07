# Native delayed-sampling history Test Design

Date: 2026-10-11. Status: Implementation candidate for Conformance #53.
Traceability: M1-002/003/005/008/009; COUNTER-01, FAIL-01, CONTRACT-01,
NOCHANGE-01, RESTART-01 and BUILD-01; parent Conformance #15.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[existing fault profile](M1-native-history-failures.md).

`make native-history` now requires the existing native counter failure/recovery
checks plus two delayed-sampling checks. The exact receipt kind identifies this
wider scope; a historical seven-check failure receipt cannot qualify it. Old
evidence remains bound to the driver and candidates that executed it.

## Owned suspension

The root controller signals only the Core process handle it explicitly launched
in the fixed private jail. The actual base `ps` row must match that owned PID,
real/effective UID and GID 32767 and a running state before suspension. After
SIGSTOP, a bounded read must observe stopped state. A separate complete parent
PID snapshot must contain no child of that Core. The controller waits a fixed
35 seconds with cancellation, then repeats both independent native checks.
No discovered PID grants signaling authority and no raw process rows are exported.
[OpenBSD ps(1)](https://man.openbsd.org/ps.1) defines the native state/authority
fields; the actual pinned guest executable and its hash are the test input.

An idle public generation immediately before the stop must match the independently
bracketed ready predecessor. A collection racing the stop, any unexpected child,
unknown process state/authority or failed resume prevents qualification. SIGCONT
is sent to the same owned handle on success and on error/cancellation. Failed
resume kills/reaps only the owned process group through the existing cleanup.
The controller and SSH probe deadlines bound the whole profile. No native clock,
interface, counter, configuration or original guest executable is modified.

## Independent observations

While Core is still stopped, an unprivileged getifaddrs read establishes the
counter lower bracket. The controller resumes Core, waits for a completed
publication and selects the exact next generation in the existing context.
Periodic and requested refreshes can both execute after SIGCONT; picking the
latest would risk silently skipping the first post-pause point. The selected
native counter interval and every source row must fit the independent before/
after getifaddrs bracket, and selected lo0 history must match its raw counter
and interface pages exactly.

| Mandatory new check | Required independent result |
|---|---|
| owned Core pause / timing gap | The entire old window is the exact prefix, followed by one adjacent ready point. Identity clues match and raw totals never decrease. Counter completion separation is greater than 30 seconds, intervals do not overlap, continuity is timing-gap and delta is null. Raw totals remain available; this is not relabelled as reset/failure/zero. |
| same-Core continuous resumption | Every following sample through the next selected native generation is adjacent and eligible, with exact public-source differences/nanoseconds. The gap and its prefix remain unchanged. No line crosses the null delta; pinned pre-pause and gap views remain immutable. |

API, actual CLI and compiled Console full/HTMX fragment views must agree for the
gap, predecessor and every selected recovery point, including all table cells,
source links and SVG segments. The next selected native generation gets its own
getifaddrs bracket; each intermediate periodic/refresh pair is independently
compared to pinned public raw counter/interface sources. The oracle preserves
exact uint64 strings, including genuine synthetic zero and high-value decreases.

Boundary/mutation regressions reject exactly 30 seconds as this gap, accept
30 seconds plus one nanosecond, and reject changed prefixes, context/sequence
substitutions, missing facts, identity changes, counter decreases, overlap,
invented deltas and an invalid first recovery hidden behind a valid latest pair.
Process-state and child-snapshot regressions reject ambiguous identity, extra
rows, unknown states, malformed CPU suffixes and child presence. Cancelled
pause and nonwrapping exact generation selection are exercised separately.

## Qualification and limits

All component Test/Fuzz seed groups, ordinary source/composition checks,
aggregate PF checks and all nine named history checks are mandatory. Require
clean signed frozen three-repository source closures, actual native/tool/image
hashes, authority refusals, jail restoration, bootstrap refusal, five no-change
snapshot comparisons and owned process/listener/VM/base/source cleanup. Run
host foundation/Go/race/bounded-fuzz gates and retain failed native candidates.
Sanitized evidence contains only fixed checks, counts and fingerprints.

This qualifies delayed native sampling at selected lo0, not backward/overlapping
clock adjustments, interface recreation/identity changes or counter resets.
Kernel brackets are not an external wire meter or an atomic snapshot. The
single-guest profile does not qualify forwarding during suspension, browser
execution/accessibility, sustained resources, hardware performance or full M1.
Core startup suites remain compiled only; native fuzz exercises seed corpora.
No product injection option, new dependency, persistent service or live lab
change is introduced. Parent #15 remains open for the other native cases.
