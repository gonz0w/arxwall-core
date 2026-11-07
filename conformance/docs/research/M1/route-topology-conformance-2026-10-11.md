# Independent native route topology evidence

Date: 2026-10-11 (project local date). Scope: [Conformance #47](https://github.com/gonz0w/arxwall-conformance/issues/47),
child of [#15](https://github.com/gonz0w/arxwall-conformance/issues/15).
Trace: M1-001/002/003/005/009; NATIVE-01, PARSE-01, CONTRACT-01, NOCHANGE-01,
BUILD-01. [Test design](../../testing/M1-native-route-topology.md),
[sanitized receipt](route-topology-conformance-2026-10-11.json).

## Result and candidates

The scoped independent route/read/PF composition passed on an isolated OpenBSD
7.9 AMD64 guest. All 8 IPv4 and 14 IPv6 table-zero routes matched
fixed independent base route(8) before/after readings. Every limit-one API/CLI
page, full Console page, workspace fragment and pinned API replay passed;
no row was reduced to global cell presence. The receipt records only counts,
assertions, toolchain/profile and source/native hashes, with no route inventory.

| Repository | Executed signed revision | Selected inputs |
|---|---|---:|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | 134 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `356a33801d4e6f37b4e164cc4928fa6d7fb44872` | 65 |

All 237 selected source blobs matched their committed
candidate and current bytes before execution, and the exact same source closure
was verified afterward. Core and Console merge signatures were verified valid by
GitHub; the Conformance SSH signature and author DCO were verified locally.
Evidence-only follow-up commits preserve the executed source. Core/Console
runtime is unchanged by this increment. Parent #15 and full M1 remain open.

## Independent native boundary

Core/CLI compiled with pinned native Go 1.27.1/CGo; the actual Console and
independent checker/component test binary were checksum-verified pure-Go
OpenBSD cross-builds. The ordinary checker and Core/CLI/Console ran as nobody,
using separately initialized private credentials and owned loopback listeners.
The surrounding aggregate PF group used its separate disposable root controller
and reviewed helper fixture, with products at the existing unprivileged identity.
Both checker root refusal and PF-controller unprivileged refusal passed.
Broader Core startup/lifecycle suites were compiled only; no component acceptance
is inferred from their compilation.

The oracle executes only `/sbin/route -n -T 0 show -inet` and `-inet6` with clean
environment, bounded output and owned subprocess deadlines. It uses its own Go
net.IP/IPMask decoder, distinct from Core's netstat utility/netip decoder. It
checks canonical destination/prefix, IPv6 zone, numeric/link-layer gateway,
flags, nullable MTU and printed lock, priority and interface. The independent
route/netstat binaries and native route/socket/address headers are hashed.
This is utility/decoder independence on a stable known fixture, not an atomic
kernel snapshot or a second independent kernel implementation.

The before-reads preceded requesting a new completed generation. Both known
families were ready with exact nonzero counts; combined API pages had complete
family metadata matching their summary and preserved IPv4-then-IPv6 order.
Each limit-one cursor selected the same original page across API and CLI, with
all family metadata, successful timestamps, topology and exact uint64 accounting
unchanged. Both HTML forms matched every row's eight displayed cells, including
scope zone and unknown MTU, without accepting a value from another row. A second
API read of every pin retained exact facts/times. Only view time and the current
collecting indicator may change. After-reads matched before-reads and all public
topology rows, retaining order and duplicate/multipath multiplicity.

Only live native Refs/Use accounting is excluded from topology comparison.
Public API/CLI/replay and HTML accounting remain exact. Zero, above-2^53 and
maximum-uint64 cases are independent synthetic regressions; no native high-volume
traffic claim is made. Missing facts cannot substitute an empty family. There is no
topology-churn retry; malformed/unsupported headings, later records, controls,
truncation or output/line/row overflow acquire no prefix facts. Native row
qualification is limited to the topology present in this recorded guest;
additional network formats and all routing tables are separate work.

## Mandatory gates and preservation

All 18 ordinary checks, 7 aggregate PF checks and 53 named
independent component tests/fuzz seed groups passed. The component names and
fixed public check identifiers are in the JSON. Portable execution omits native
route/OS/counter checks and cannot qualify. The native report requires exactly
two ordered family/count objects; missing, zero, substituted, duplicate-key or
private receipt fields and omitted check identifiers refuse qualification.

All 5 native before/after snapshot comparisons passed. Configuration,
PF, forwarding settings and started service snapshots remained unchanged; route
topology remained unchanged while live Ref/Use activity was excluded. Rotated
bootstrap-key rejection, owned product/listener shutdown, VM teardown and
immutable base/source verification passed. The separate
PF group also passed independent native readings, denial, stale retention,
explicit recovery and restart expiry. Labelled rule/service groups and prior
forwarding faults were not rerun; their evidence remains candidate-bound.

The recorded profile is QEMU 11.1.1 TCG on arm64,
4 virtual CPUs and 4096 MiB. Isolated user networking
restricts management to loopback SSH and supplies no host mounts. No live gateway,
NAS or compute service was modified, no product service installed/enabled and
no appliance performance or cutover acceptance is inferred.

## Attempts and checks

- `356a33801d4e6f37b4e164cc4928fa6d7fb44872`: all scoped native gates passed.

`make check lint test secrets go-check go-race go-fuzz` passed: 54 Python tests,
normal/pure-Go behavioral checks, vet/race, pinned builds/cross-builds and six
bounded host fuzz targets. Updated route seeds passed again. Native execution
requires every component test/fuzz seed PASS; native mutation fuzzing is not
claimed. Regressions change each topology field and successful fact timestamp,
family counts, row order/multiplicity, exact accounting and every displayed cell.
They reject malformed whole tables, fabricated zeros, missing/partial families,
cross-row substitutions and replaced count/scope receipts. Required foundation
and Go checks passed again for the evidence-only follow-up.

Independent physical raw-counter readings, induced native history resets,
interface recreation/timing/failure cases, complete route freshness/partial UI
semantics, active-worker/collector forwarding failure, installed confinement,
actual browser/accessibility execution, resources/hardware performance and full
M1 remain open. This scoped route result leaves both parent #15 criteria unchecked.
