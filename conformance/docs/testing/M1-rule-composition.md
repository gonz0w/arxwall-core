# M1 independent labelled PF rule conformance

Status: Implemented candidate with scoped
[native evidence](../research/M1/rule-conformance-2026-10-10.md) at exact revisions.
Related: [decision 0004](../decisions/0004-independent-rule-composition.md), Core's
M1 PRD/EDD/Test Design, ADR 0020 and pf-rules v1 contract.

| Mandatory native rule check | Required behavior | M1 trace |
|---|---|---|
| rules-missing-api-cli-console | Configured listener absent; null facts/count/scope/scanned and explicit missing API/CLI/HTML | FAIL-01, CONTRACT-01 |
| rules-capability-authentication-and-selectors | Rule capability independent of aggregate PF; authentication and strict selectors at both HTTP boundaries | AUTH-01, HTTP-01, CONTRACT-01 |
| rules-native-oracle-api-cli-console-and-pages | Independent numbered native reads bracket all six totals; exact API/CLI/full and fragment HTML; all three limit-one pages, duplicate labels and main-only scope | NATIVE-01, RULE-VIEW-03/04, CONTRACT-01 |
| rules-pinned-cache-remains-immutable | Twenty selected reads preserve counters, rows and fact/attempt times | RULE-VIEW-03, CONTRACT-01 |
| rules-listener-outage-retains-stale-facts | Same Core; stale native-error preserves facts and times; OS remains ready; old selected generation unchanged | FAIL-01, RULE-VIEW-05 |
| rules-explicit-fixture-restart-recovers | Explicit stopped-listener fixture socket removal and restart; same Core recovers, old stale selection stays fixed | RULE-VIEW-05, RESTART-01 |
| rules-failed-dispatch-preserves-interlock | Fixed failing child; listener exits 70, marker remains, stale cached facts remain, listener restart exits 70 | RULE-VIEW-02, FAIL-01 |
| rules-core-restart-expires-api-cli-and-html | Same Console; current missing after restart, old generation/cursor 410 across API/CLI/full and fragment HTML without fallback; marker retained | RULE-VIEW-06, RESTART-01 |
| rules-owned-process-and-listener-shutdown | Owned products reaped, TCP ports released, no listener connection and failed-dispatch marker preserved | LIMIT-01 subset |

Run the host gates and portable composition, commit all three candidates, then
run `make native-rules`. This separate manual target requires sixteen ordinary
native read checks (including `rules-synthetic-console-pages-and-freshness`),
nine rule checks, both controller privilege denials and every named independent
component test/fuzz seed. It reuses only Core fixture preparation; aggregate PF's
seven native helper checks remain a separate `make native-read` qualification.
Neither omission nor a portable profile can qualify. Source hashes/revisions,
static listener/entry profile, explicit checksum-verified actual worker installation
before the baseline (parent preparation initially leaves its standalone test
worker), fixture-before-baseline, unchanged configuration/
PF/forwarding/service snapshots, route topology, bootstrap-key rejection, VM
teardown and base-image checks are required. Diagnostics stay in ignored .tools.

The independent decoder checks required nullable fields, exact uint64 decimal
strings, attempt/fact ordering, main scope, count/scanned bounds, ordered ordinals,
label byte/control bounds, page cardinality and canonical generation cursors.
The native text oracle admits only the two fixed OpenBSD source-tracking
headings/blank lines plus exactly one rule row, then checks eight numeric columns,
overflow and aggregate sums;
it does not import Core's parser. All six totals must fall inside independent
before/after reads at the same ordinal/label. Four bounded churn attempts are
allowed; a reset or mismatch prevents qualification.

Compiled Console synthetic fixtures cover precision above 2^53/max uint64,
missing versus empty, stale, explicit unconfigured capability, escaped future
status, unknown state and malformed numeric totals. Synthetic full and qualified fragment
workspaces match exactly and make one backend request each. Live selected
workspaces permit only ordered per-request as_of times within 30 seconds and the current collecting
indicator; facts,
collection times, generation, rows and all other workspace content match exactly. Browser selectors
are rejected before backend access. Independent component mutations reject
fabricated rows/cells, missing/duplicate metadata, wrong times, wrong cursors,
malformed text and non-monotonic brackets. A fourth host fuzz target exercises
rule envelopes/cursors and numbered native text; native mutation fuzzing is not
claimed.

Bounds: 2 MiB HTTP/child output, 4096 scanned main rules, 512 labelled rows,
500 rows/page, 8192 bytes/native text line, explicit request/process deadlines
and an eight-minute controller deadline. Root is trusted fixture orchestration.
No raw rule policy, state table, rates, cross-reload identity, packaged startup,
installed listener service, stress/resource budget, independent route accuracy,
dual-stack forwarding continuity, hardware or browser accessibility acceptance
is established. Full M1 acceptance remains open.

## Current wider profile

The [standalone worker matrix](M1-worker-failure-matrix.md) and
[public failure matrix](M1-public-worker-failures.md) widen `make native-rules`.
The current receipt requires nineteen ordinary checks, fifteen rule checks and
ten standalone worker checks, both controller privilege refusals, five intact
failed-marker archives and original-image restoration. Historical nine-rule
receipts retain their named candidates and scope. The original single failed
dispatch still leaves its marker intact at shutdown.

The [grouped rule peer denial matrix](M1-rule-peer-denials.md) extends the current
profile to twenty ordered public-rule checks and six exact phase/mode/count rows.
Earlier fifteen-check receipts retain their original candidates and scope.

The [authorized admission failure matrix](M1-rule-admission-failures.md) extends
the current profile to twenty-nine public rule checks and eight additional intact
failed-marker archives. Historical receipts retain their original scope.

The [active fixed-worker fault](M1-active-rule-dispatch.md) widens the current
profile to thirty-two public rule checks and one additional intact dispatch
marker archive. Historical receipts retain their tested candidates and scope.
Its [native receipt](../research/M1/active-rule-dispatch-conformance-2026-10-14.md)
records the scoped active fault, original failed attempt and complete retained
gates at the named candidates; normal collector/ioctl interruption remains open.
