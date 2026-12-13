# Independent ordinary traffic-window qualification

Status: implementation candidate, 2026-10-10.
Tracking: [Conformance #29](https://github.com/gonz0w/arxwall-conformance/issues/29),
scoped child of [#19](https://github.com/gonz0w/arxwall-conformance/issues/19),
paired with [Console #14](https://github.com/gonz0w/arxwall-console/issues/14).
Design authority is the reviewed Core traffic-dashboard packet and ADR0021.

The checker consumes public JSON and compiled Console HTTP responses without
importing product types. Integer quotient/remainder rounding, cross-multiplied
peaks and partitioned endpoint coverage provide independent arithmetic oracles.
Literal zero, unequal-duration and uint64-overflow/identity-overlap fixtures
exercise the arithmetic, source-order and lifetime boundaries.

| Packet gate | Exercise | Required evidence |
|---|---|---|
| A-ARITH | Whole intervals, exact arbitrary sums, duration weighting, peaks, per-identity runs | Exact summary fields; wrong totals/rates/coverage rejected |
| A-WINDOW | Full and clipped windows, no whole interval, all source frames | Independently derived SVG endpoints, bounds, inclusion and union coverage |
| A-SELECT | Every source-generation link, selected detail, pinned reset/reload and explicit current | Canonical escaped links and one backend read; presentation fields never reach Core |
| A-AUTH | Malformed selectors, unavailable windows/sources, expiry | Fixed denials, no old chart/table and no retry/current substitution |
| Native composition | Actual Core/CLI/Console plus fixed public fixture server | All mandatory read/PF checks and component passes at exact signed candidates |

`history-window-summary-and-selection` is mandatory in `make native-read` and
`make native-rules`. Fixture scenarios are explicitly synthetic; native source
collection and counter-page parity remain separate assertions. Receipts identify
source closure, profile, unchanged disposable baseline and teardown.

For [Core #137](https://github.com/gonz0w/arxwall-core/issues/137), the
twentieth ordinary check, `history-native-pinned-interval-full-and-fragment`,
uses real loopback samples after a newer generation is available. Require
the selected endpoint, exact source rows, summary, SVG and navigation pins
in both responses. On restart, require expiry in both modes with no SVG,
source table or chart data. The [OpenBSD receipt](../research/M1/traffic-openbsd-2026-12-13.md)
distinguishes these checks from the guest component tests.

No enhanced chart asset, browser chart-data endpoint, real-browser matrix,
forwarding throughput/resource budget or full M1 acceptance is qualified here.
The broader parent issue and remaining chart/CSP work stay open.
