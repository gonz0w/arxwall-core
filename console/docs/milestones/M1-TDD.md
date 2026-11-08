# M1 Console browser and observation Test Design

Status: Proposed implementation candidate. Date: 2026-10-08.
Canonical requirements: sibling Core docs/milestones/M1/PRD.md, EDD.md and TDD.md.
Related: [decision](../adr/0001-browser-boundary.md).

The aggregate PF increment follows [ADR 0002](../adr/0002-pf-observation-views.md).
Published PF examples retain source/hash/license provenance separately from the
earlier inventory vectors.
The [2026-10-09 PF evidence](../research/M1/console-pf-2026-10-09.md) records the
passing candidate, native component outcomes, source receipt and scoped browser
inspection. Native PF-to-browser and forwarding acceptance remain open.

| Requirement/test | Exercise | Required result |
|---|---|---|
| M1-004 / AUTH-01 | Unauthenticated read, valid/invalid login, global throttle, session fixation/logout/restart, idle/absolute expiry and capacity | Separate private browser authority, bounded sessions, rotation/revocation and no credential disclosure |
| M1-004 / HTTP-01 | Host, absolute/encoded paths, cross-origin/same-site POST, missing/duplicate Origin, missing/duplicate CSRF, oversized/ambiguous forms | Fixed refusal before backend access; no reflected arbitrary input |
| M1-003 / PRIV-01 | Root constructor/command startup, endpoint profiles and private files including valid in-directory symlink | No root service; literal loopback only; same inspected regular inode and strict private modes |
| M1-005 / CONTRACT-01 | Published synthetic vectors, uint64 maximum, generation mismatch/cursors, expired ID and API errors | Independent decoding, exact strings/nulls, one generation per view and explicit expiry without fallback |
| M1-002 / FAIL-01 | Missing/empty/stale/unsupported/partial/unknown statuses, Core offline, PF unimplemented | Distinct facts/attempt timestamps and visible gaps; no zero or enforcement-success substitution |
| M1-006 / UI-01 | Full-page forms/navigation, light/dark, keyboard, narrow viewport, table scrolling and hostile text | Escaped semantic HTML, usable no-JS views, accessible labels and visible development status |
| M1-007 / LIMIT-01 | Handler admission, session saturation, large/malformed responses, concurrent views, cancellation | Explicit bounded refusal, host race checks, no native work per browser request |
| M1-008 / RESTART-01 | Actual compiled Console init/start/login-page/SIGTERM, real HTTP cookie login/logout and listener owner cancellation | Clean process/listener shutdown; restart invalidates browser authority state |
| M1-009 / BUILD-01 | Foundation/CGo/pure-Go/race/fuzz/cross builds, real native loopback suites and paired source receipts | Exact candidates/binaries, required separate root probes, sanitized evidence and VM disposal |

| M1-002, M1-005 / FAIL-01, CONTRACT-01 | PF disabled/zero/max uint64/stale/missing, malformed bool/count/fact absence, unknown/additive status, summary omission and selected generation mismatch | Exact bool/string facts; distinct attempt/fact times; explicit unsupported/absence and no fallback |
| M1-005, M1-006 / CONTRACT-01, UI-01 | Real public PF backend HTTP to authenticated Overview/System/Access; generation link, expired selection, invalid pagination, unknown markup | One selected generation per view, escaped status, no zero/disabled substitution or enabled-to-enforcement claim; keyboard/no-JS/narrow review |

Native Console component tests consume published synthetic API vectors and actual
private IPv4/IPv6 loopback HTTP. Core's new credential regression runs in the same
disposable guest. They do not establish native inventory-to-browser integration,
independent Conformance, forwarding/performance or full M1 acceptance. Manual
browser evidence identifies browser and exercised paths; it does not establish
WCAG conformance or all-browser coverage. History charts follow [ADR 0003](../adr/0003-traffic-history.md); Manual HTMX reload follows [ADR 0004](../adr/0004-manual-htmx-reload.md); automatic
updates and the complete browser matrix remain open. Actual native inventory-to-chart and independent history acceptance
remain open.

## History increment

| Requirement/test | Exercise | Required result |
|---|---|---|
| M1-002, M1-005 / COUNTER-01, CONTRACT-01 | Seven published synthetic vectors; max uint64, real zero, reset, identity change/absence, timeout and timing gap | Exact strings and rational division; no estimate across an excluded interval |
| M1-005, M1-007 / CONTRACT-01, LIMIT-01 | Independent real HTTP consumer, duplicate/unknown/overlong selectors, mismatched name/context/generation, sample limits, contradictory deltas/timestamps, future statuses | Bounded refusal or visible unknown with no inferred rate; one operation, no fallback |
| M1-002, M1-006 / FAIL-01, UI-01 | Authenticated history pages, expired/absent/pending views, hostile names/status, chart/table agreement, no-JS and keyboard/narrow browser review | Explicit gap/absence, escaped SVG/text, exact accessible table, scroll contained in labelled regions |
| M1-009 / BUILD-01 | Host race/three bounded fuzz targets, native component suites with mandatory assertion names and unchanged isolation gates | Exact signed candidate and source/vector closure; skipped/manual tests cannot satisfy native checks |

The opt-in `TestTrafficBrowserPreview` is an explicitly synthetic loopback fixture
for layout review only. It is excluded from mandatory native component assertions.
Published vectors are pinned with SHA-256/license/revision provenance in testdata.

The [traffic component receipt](../research/M1/console-traffic-2026-10-09.md) records
the qualified candidate and explicit remaining acceptance work.

## Manual reload increment

| Requirement/test | Exercise | Required result |
|---|---|---|
| M1-004, M1-005 / HTTP-01, CONTRACT-01 | Full/fragment requests, exact/duplicate/foreign HX headers, session denial, selectors and backend errors | Same escaped workspace/facts; no authority bypass, one read, exact selection, qualified errors remove old facts |
| M1-006 / UI-01 | Explicit keyboard reload, focus/status, selected history expiry and ordinary href/forms | No navigation or polling during reload; expiry removes chart, current link preserves name; normal GET fallback |
| M1-004, M1-007 / HTTP-01, LIMIT-01 | Pinned local assets, CSP, disabled eval/scripts/history/styles, static routes/methods/query | Reviewed byte hash, fixed routes, no inline/eval/CDN; existing bounds preserved |
| M1-009 / BUILD-01 | Asset/license/provenance source closure, required native component and independent composition checks | Exact signed candidates, symlink refusal, named passes and unchanged VM isolation |

The opt-in TestReloadBrowserPreview is synthetic, temporary and excluded from
mandatory native assertions. Browser review identifies exercised cases; full
screen-reader, dark/reduced-motion and all-browser acceptance are separate.

## Labelled rule increment

Related: [ADR 0005](../adr/0005-labelled-rule-views.md). The public Core contract
and synthetic vectors are pinned in `testdata/pf-rules-provenance.json`.

| Requirement/test | Exercise | Required result |
|---|---|---|
| M1-001, M1-005 / CONTRACT-01 | Six public vectors; canonical uint64 maximum; all six fields; duplicate labels and ordinal holes; optional summary | Exact facts, one public read per view, compatible old summaries and generation-pinned detail links |
| M1-002 / FAIL-01 | Missing, successful empty/all-unlabelled, stale, unknown status, unconfigured, pending and offline/authentication failures | No fabricated zeros/scope; facts/attempt intervals separate; honest scope and unknown status |
| M1-005, M1-007 / CONTRACT-01, LIMIT-01 | Incorrect scope/count/scanned/label/ordinal; noncanonical or missing integer; short/contradictory page; cursor resource/generation/offset/limit and expiry | Refusal of malformed facts, bounded one page, selected generation never falls back, no automatic pagination |
| M1-004, M1-006 / HTTP-01, UI-01 | Real backend HTTP through authenticated HTML; hostile labels/status; invalid selectors; ordinary links; full/manual workspace reload; narrow keyboard table navigation | Escaped semantic data, active Access navigation, exact selection and equivalent workspace, denial before backend read |
| M1-009 / BUILD-01 | Native unprivileged consumer suites/root refusals/lifecycle and source/vector receipts; host race/five bounded fuzz targets | All named mandatory probes, unchanged isolation/teardown, identified candidates and explicit acceptance limits |

`TestRuleBrowserPreview` is an opt-in synthetic local fixture excluded from native
mandatory assertions. It supplies no browser/backend authority and establishes
layout behavior only. Native component testing does not close actual native
rule-to-browser composition or independent rule Conformance.

The [labelled rule component receipt](../research/M1/console-rules-2026-10-10.md) records
the qualified candidate and remaining integration/acceptance work.

## Ordinary traffic-window increment

Related: [ADR 0006](../adr/0006-traffic-window-selection.md) and Core's reviewed
TRAFFIC-A01–A06 / A-ARITH/A-WINDOW/A-SELECT/A-AUTH packet.

- `TestTrafficWeightedSummaryAndClippedBoundaries` checks duration weighting,
  whole/partial/no-whole windows, exact sums and clipped SVG endpoints.
- `TestTrafficIdentitySegmentsOverflowAndCoverageUnion` checks sums above uint64,
  overlapping wall clocks, per-identity coverage and no combined lifetime rate.
- `TestTrafficWindowQueriesRefuseBeforeRead` and `FuzzTrafficWindowSelectors`
  check canonical UTC, paired fields, duplicates, unknown fields, controls,
  generation syntax and encoded bounds before backend access.
- `TestTrafficWindowPinnedLinksOneReadAndUnavailableSelection` checks one public
  read, selector separation, pinned full/fragment parity and fixed unavailable/
  expired errors without old facts or fallback.
- `TestTrafficBaselineZeroAndMaximumWindow` distinguishes true zero, baseline
  and the maximum 360-frame/359-interval window.

Native component suites require these named assertions automatically. Independent
compiled-Console oracles remain in Conformance, without product imports. The
ordinary increment adds no executed chart-data or enhanced-browser qualification.

## Base-service process observation increment

Related: [ADR 0007](../adr/0007-base-service-observations.md), Core SVC-001–006 /
SVC-U01 / SVC-A02 and [Console #29](https://github.com/gonz0w/arxwall-console/issues/29).

| Test | Required behavior |
|---|---|
| TestServicesPublicContractOneReadAndSelection | All four pinned public vectors; one read, exact generation, no paging/selector fallback |
| TestServicesMalformedFacts / FuzzServiceDocument | Required integer fields, fixed names/order/scope, bounds and sum, explicit unknowns, valid intervals; malformed data refused |
| TestServicesLiteralQuery | Only literal canonical generation, no encoded alias/empty separator |
| TestServicesBackendHTMLAndFragment | Real public HTTP into authenticated semantic HTML; twelve exact rows or missing, scope/unknown health, separate times and full/fragment parity |
| TestServicesFailuresQueriesAndAuth | Older-Core unavailable, pending/expired/offline/auth failures clear facts; boundary and query refusal before read |
| TestServicesUnknownStatusEscapesAndRetainsTimes | Escaped unfamiliar status, no fresh/healthy inference, original retained interval |

`TestServiceBrowserPreview` is an opt-in synthetic layout fixture excluded from
native mandatory assertions. Native consumer evidence does not prove real native
service-to-browser composition or close independent Conformance/full M1.

The [service consumer evidence](../research/M1/console-services-2026-10-10.md)
records the exact native candidate and scoped browser review. Full dark,
reduced-motion, no-JS engine and screen-reader acceptance remain unchecked.

## Named local service-check increment

[ADR 0008](../adr/0008-named-service-checks.md), reviewed Core service-checks v1
and Console #31 scope M1-002/004/005/006/009 and NTP consumer semantics.

| Tests | Required behavior |
|---|---|
| TestServiceChecksPublicVectors | All 18 pinned vectors: one fixed API read or selector refusal; selected generation never falls back; published HTTP failures preserved |
| TestServiceChecksMalformedAndFuture / FuzzServiceCheckDocument | Fixed identity/cardinality/scope, required bounded result, intervals/count/freshness; contradictory evidence refused; future values uncertain |
| TestServiceChecksHTMLAndFragment | Actual public HTTP to authenticated full/fragment workspace; exact labels, original times, System navigation and one read; no credential disclosure |
| TestServiceChecksFailuresQueriesAndAuth | Old Core/pending/expired/offline/backend-auth behavior, literal selector and authority/session refusal before read |
| TestServiceChecksUnknownValues | Hostile status/result escaped; Unknown for unfamiliar evidence; stale original facts retained |

`TestServiceCheckBrowserPreview` is an opt-in synthetic layout fixture, excluded
from mandatory native assertions. Native execution of cross-built pure-Go
consumer suites does not prove native daemon-to-browser composition. Full
no-JS engine, dark/reduced-motion, screen-reader and multi-browser acceptance
remain separate unless an exact browser receipt explicitly exercises them.

The [named-check receipt](../research/M1/console-service-checks-2026-10-15.md)
records the executed candidate, two unqualified attempts, diagnostic isolation
and explicit native/browser limits.
