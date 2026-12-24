# M1 independent read composition

Status: Implemented candidate with scoped
[initial read evidence](../research/M1/read-composition-2026-10-08.md) and
[history evidence](../research/M1/history-conformance-2026-10-09.md) at exact revisions.
Related: Core `docs/milestones/M1/{PRD,EDD,TDD}.md` and
[independence decision](../decisions/0001-independent-read-checker.md).

| Mandatory native check | Behavior | M1 matrix coverage |
|---|---|---|
| explicit-bootstrap | Private state, distinct credentials, repeat init refusal | BUILD-01, AUTH-01 subset |
| backend-authority-and-authentication | Missing, wrong, Console and duplicate authorization denied; hostile Host/Origin/fetch metadata denied | AUTH-01, HTTP-01 subset |
| public-pages-and-cli | Independent envelope validation; same selected generation, every API/CLI row through limit-one paging; CLI OS summary parity | CONTRACT-01 subset |
| independent-native-os-and-interface-facts | Actual OpenBSD 7.9 release and independently read interface names/indices match; all native read sections ready | NATIVE-01 subset |
| browser-login-and-selected-facts | HTTP login forms, credential separation, resource requests preserve challenge, cookie flags, selected generation and first-row interface/counter/route HTML parity; PF remains explicit 501 | AUTH-01, CONTRACT-01 subset |
| history-selector-boundary | Missing/duplicate/unknown/invalid selectors and unauthenticated history; Console selector refusal | HTTP-01, CONTRACT-01 subset |
| history-public-api-cli-and-cache | Capability flag, absent-name API/CLI/HTML; native selected history/CLI/HTML agreement and pinned reads after refresh; portable explicit absence | CONTRACT-01, FAIL-01 subset |
| history-native-counter-page-oracle | Native lo0 last continuous pair versus public counter/interface pages at source generations; independent exact difference/timing validation | NATIVE-01, COUNTER-01 subset |
| independent-native-route-api-cli-console-and-pages | Stable table-zero route(8) before/after topology, both-family counts, every limit-one API/CLI and full/fragment HTML route row with immutable replay | NATIVE-01, CONTRACT-01, NOCHANGE-01 subset |
| independent-native-counter-api-cli-console-and-pages | Independent getifaddrs kernel source/identity/MTU and timestamp brackets; every raw-counter API/CLI/full/fragment page and immutable replay | NATIVE-01, CONTRACT-01, NOCHANGE-01 subset |
| history-synthetic-console-chart-and-table | Compiled CLI and Console against seven public vectors and three generated windows, all table cells and interval coordinates, zero/gaps, escaped unknown and malformed-delta refusal | COUNTER-01, UI-01, CONTRACT-01 subset |
| pf-synthetic-console-facts-and-freshness | Compiled Console against public synthetic PF vectors and additive/malformed responses; exact metrics/status/times and absence | CONTRACT-01, FAIL-01, UI-01 subset |
| rules-synthetic-console-pages-and-freshness | Compiled Console against six public rule vectors; exact totals/rows/times, missing/empty/stale, escaped future states, selector denials and full/fragment parity | CONTRACT-01, FAIL-01, UI-01 subset |
| history-restart-expiry | Old-context history refused by API/CLI/HTML with no current fallback | FAIL-01, RESTART-01 subset |
| csrf-origin-refresh-and-logout | Host, CSRF and foreign Origin denial; explicit refresh and logout/revocation | AUTH-01, HTTP-01 subset |
| console-restart-invalidates-session | Owned listener shutdown/rebind; old session denied after restart | RESTART-01 subset |
| core-outage-restart-and-expiry | Connection error 502; Core restart context changes; old generation 410 in API and HTML; explicitly selected new generation recovers | FAIL-01, CONTRACT-01, RESTART-01 subset |
| owned-process-and-listener-shutdown | Owned services stop and their loopback listeners can be rebound | LIMIT-01 subset |

The [native route topology check](M1-native-route-topology.md) additionally walks
every selected route page against independent base route(8) reads and checks
each full/fragment HTML row. It keeps both family counts and multiplicity. The
[native byte-counter check](M1-native-byte-counters.md) independently brackets
getifaddrs kernel readings and compares every raw-counter full/fragment row.

Portable execution omits native-facts, native-route and native-counter-oracle identifiers. The native driver rejects
portable profiles, any omitted check, nonzero exit or a failed snapshot/teardown/
baseline/bootstrap-key comparison. Independent component tests and fuzz seeds
also require every named PASS; exit zero alone is insufficient. Cross-builds cannot
substitute for this run.

Contract fixtures are copied public examples with source provenance. The checker
uses its own map-based decoder, numeric-string validation and HTTP/CLI clients;
it imports no production DTOs or packages. Tests reject malformed success,
missing/empty conflation, overflow, trailing or oversized JSON, changed generation,
redirects, missing no-store and reflected credentials. The environment and output
caps are tested independently. Race and bounded decoder fuzz gates accompany
normal and pure-Go tests. Driver tests ensure partial results cannot qualify.

Bounds: 2 MiB response/child output, explicit request/startup/command deadlines,
eight-minute composition deadline, bounded page traversal and fixed operations.
Child commands have a clean environment and owned process groups. On failure the
checker stops its services and removes its state; service cleanup failure prevents
success. The native fixture additionally verifies VM teardown and its base image.

This is an HTTP form client, not a browser engine or accessibility acceptance.
It inspects cookie attributes but does not prove browser SameSite enforcement.
It compares all paged API/CLI rows and the first selected interface/counter HTML
row. The additional native route and counter checks compare every full/fragment row.
Native independent comparison covers OS release, interface names/indices and
stable table-zero route topology and kernel byte-counter brackets. External
hardware/wire metering and induced native history faults remain separate.
Native snapshots are the existing VM
fixture's comparisons, not proof of continued forwarding. This ordinary group leaves PF unattached. The separate mandatory
[PF composition](M1-pf-composition.md) starts the reviewed disposable helper.

Remaining M1 acceptance includes packaged privileged startup, full helper
stress/denial, full rule stress/denial coverage, stale/missing/partial native generations,
dual-stack and existing-flow peers, forwarding during failures, stress/resource
budgets, induced native history resets/recreation/failure and the full browser/manual UI matrix.
Existing component evidence is useful but does not close these independent gaps.

History follows [decision 0002](../decisions/0002-independent-history-checker.md).
Published history/management vectors are embedded with revision/hash/license
provenance for reproducible isolated fixture checks. Regressions reject missing
nullable fields, wrong exact differences/duration, source/context disagreement,
identity changes, overlap, window overflow, fabricated HTML rates/rows and altered
SVG positions. The 360-point bound, max uint64 and unknown-status gap recovery are
checked. Two bounded host fuzz targets cover envelope and history/HTML inputs.

The history arithmetic check uses public counter/interface pages sharing Core's
observation source. The separate kernel oracle checks raw-counter accuracy;
neither check supplies an independent physical traffic meter.
Fixture reset/identity/timing failures remain synthetic. The HTML checker examines
all history rows but remains a scoped HTTP client; keyboard, screen-reader,
light/dark/reduced-motion and browser engine acceptance remain independent work.

## Selected counter resets and recovery

For each synthetic window, require one request for the exact interface and
generation from each client. Compare the decoded CLI response with the entire
fixture and validate the full page and enhanced fragment against the same data.
The reset window starts at 100 received bytes, drops to 7, holds at 7, disappears
and returns at zero under a new index. Only the idle interval has a delta. Both
directions must show zero there. The reset, missing sample and new baseline have
no rate. Selecting an interval must preserve the window generation.

Verify a reset only when at least one unsigned total decreases across
comparable, adjacent generations. If clipping hides the predecessor, preserve
the reset label with a null delta. It cannot independently prove a decrease. Check both identities, both successful source statuses,
nonoverlapping intervals and a positive completion gap of at most 30 seconds.
The timing, changed identity, counter failure and partial identity fixtures
exercise separate gaps. A synthetic decrease cannot establish a kernel reset.
Keep the [disposable recreation procedure](M1-native-history-recreation.md)
within its existing zero-traffic limits.

## Reviewed local enhancement compatibility

The independent HTML oracle permits only the exact deferred local HTMX 2.0.11
script (including published SRI) and console.js pair immediately before the head
closing tag. Duplicate, misplaced, remote, altered-integrity, inline and mixed-case
script markup is refused. Existing script-free pages remain compatible; unchanged
fact/precision/freshness/chart oracles apply to enhanced pages. When that pair is
present, selected interface/counter/route pages and all ten synthetic history
vectors are additionally requested as authenticated workspace fragments. The
checker requires the fixed fragment marker, no document shell/scripts, exact
selected generation, fact/chart parity and one backend read per history request.
These are native HTTP checks, not executed JavaScript or keyboard acceptance.

Native Console source selection additionally pins both scripts and upstream
license/provenance. The matching Console manual-reload PR must merge before this
paired qualification can reproduce its enhanced branch coverage. Older script-free
Console candidates retain the existing composition coverage.

[Independent rule composition](M1-rule-composition.md) adds a separate native
listener/API/CLI/Console qualification. The ordinary group leaves rules unattached
and additionally requires compiled-Console synthetic rule fixtures.
