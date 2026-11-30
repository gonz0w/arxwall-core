# Independent native route topology

Scope: [Conformance #47](https://github.com/gonz0w/arxwall-conformance/issues/47),
child of [#15](https://github.com/gonz0w/arxwall-conformance/issues/15).
Trace: M1-001/002/003/005/009; NATIVE-01, PARSE-01, CONTRACT-01, NOCHANGE-01,
BUILD-01. Core's M1 packet, inventory Test Design and management v1 contract own
the product semantics; [ordinary composition](M1-read-composition.md) owns the
surrounding independent process/authentication/history/PF checks.

Run `make native-read` from clean committed Core/Console/Conformance siblings.
The ordinary checker and actual Core/CLI/Console run unprivileged on the owned
isolated OpenBSD 7.9 AMD64 fixture. Fixed base operations
`/sbin/route -n -T 0 show -inet` and `-inet6` supply an independent utility path
from Core's `/usr/bin/netstat` reads. The decoder uses Go net.IP/IPMask, never a
product parser, type or arithmetic routine. It admits only the recorded numeric
table-zero format, canonicalizes default/host/abbreviated network destinations,
retains IPv6 zones and checks gateways, flags, MTU/lock, priority and interface.
Empty output is failure; the native title-only empty-family format is known empty.
Malformed headings, later rows, controls, truncation and output/line/row overflow
return no prefix facts. Bounds: 2 MiB, 8192-byte scanner limit, 4096 rows/family.

The mandatory `independent-native-route-api-cli-console-and-pages` check reads
both independent families, requests a new completed generation and walks every
limit-one route page. Both ready family counts must be nonzero for this known
fixture; API metadata matches its summary. CLI uses the same generation/cursor
and preserves the complete page, family metadata and successful timestamps.
Each authenticated full Console page and workspace fragment must show that
generation and every row's eight displayed cells in that exact row. Global cell
presence cannot substitute for row identity; extra, missing, swapped or duplicated
rows refuse qualification. Every pinned API page is replayed with exact facts and
metadata; only view time and currently collecting may differ.

Independent after-reads must match the before-reads and all collected public
topology rows, including family order and multiplicity. Destination/zone, gateway,
flags, nullable MTU, printed lock, priority and interface remain exact. Only native
Refs/Use accounting is excluded from topology comparison; public API/CLI/replay
and HTML retain and compare their exact uint64 strings, including zero and values
above 2^53. There is no topology-churn retry or guessed prefix acceptance. This is
a stable fixture bracket, not an atomic kernel snapshot or cross-reload identity.

Regressions exercise defaults, host/network/scoped/mapped addresses, link/MAC
gateways, unknown MTU/lock, exact limits, duplicates and family count/order errors.
Mutations change every topology field, successful timestamp and displayed cell;
incomplete families, fabricated zero and cross-row substitutions fail. The sixth
bounded host fuzz target covers the independent native decoder and public row
validation. Native component fuzz seeds run; native mutation fuzzing is not claimed.

The native driver requires all 18 ordinary checks, seven aggregate PF checks,
every named independent component PASS, both controller authority denials,
before/after native snapshots, rotated bootstrap-key refusal, owned shutdown,
VM teardown and unchanged base/source. The route count receipt has exactly two
ordered family/count objects; absent, zero, substituted or private fields refuse
qualification. The driver includes the transitive VM/toolchain inputs in its
source closure and records independent route/netstat executable/header hashes.
Broader Core startup suites compile only in this composition; rule/service native
groups are separate. Failed native attempts stay bound to their actual candidates.
Public evidence contains hashes, bounded counts and assertions, with no raw
route inventories, host paths, credentials or private diagnostics.

Independent physical raw-counter readings, induced history reset/recreation and
failure cases, all routing tables/network shapes, full route UI freshness/partial
semantics, actual browser/accessibility execution, forwarding/performance,
installed service recovery and full M1 remain open. This adds no runtime dependency,
product mutation or live lab change; parent #15 stays open.
