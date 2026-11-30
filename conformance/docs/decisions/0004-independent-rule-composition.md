# Independent labelled PF rule composition

Status: Implemented candidate with scoped
[native evidence](../research/M1/rule-conformance-2026-10-10.md). Date: 2026-10-10.
Related: [test design](../testing/M1-rule-composition.md), Core M1 packet and
ADR 0020/public pf-rules v1 contract.

Conformance owns a map-based public decoder, numbered pfctl text parser and exact
HTML table oracle. Import no production DTOs or product assertions. Reuse Core's
pinned disposable VM preparation and reviewed fixed listener/jailed worker only.
The source receipt includes that preparation chain, all candidate sources and
executables. Compiling Core's behavioral probes during fixture preparation does
not count as running their assertions.

Root manages the explicit disposable fixture. Core, CLI and Console run as
UID/GID 65534 with empty supplementary groups, clean environments and separate
private state/credentials. Only fixed test paths and numbered pfctl reads are
used. The fixture loads five main rules and one anchor before the read-only
baseline; three main rules have labels, including duplicate labels. Rule ordinal
and exact label identify rows within a generation. Reload continuity is not claimed.

Native counters can advance during management requests. Require independent
numbered reads before and after collection to bracket each selected uint64 total;
reject resets, overflow, wrong ordinals/labels and unbounded churn. Require exact
API/CLI/HTML parity within the selected generation and all limit-one pages.
Never turn missing into zero or cumulative totals into rates.

Require initial missing, cache immutability, listener outage with retained stale
facts, explicit fixture restart, failed child dispatch with persistent interlock,
listener restart refusal and Core restart expiry through the same running Console.
The test controller may remove an owned fixture socket only after its listener
is stopped; it never clears the failed-dispatch marker. No service installation,
live gateway or automatic runtime repair is involved.

The ordinary checker separately runs the real compiled Console against six public
synthetic vectors and additive/malformed mutations. Every HTML metric, timestamp,
row, escaping, freshness state and qualified workspace fragment must agree with
an independent oracle. Synthetic fixtures and HTTP clients do not establish
native counter accuracy, JavaScript execution or browser accessibility acceptance.
All required groups, privilege denials, component passes, source receipts,
configuration snapshots and teardown comparisons must qualify together.
