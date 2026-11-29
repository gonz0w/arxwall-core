# Independent native raw byte-counter evidence

Date: 2026-10-11 (project local date). Scope: [Conformance #49](https://github.com/gonz0w/arxwall-conformance/issues/49),
child of [#15](https://github.com/gonz0w/arxwall-conformance/issues/15).
Trace: M1-001/002/003/005/009; NATIVE-01, PARSE-01, CONTRACT-01, NOCHANGE-01,
BUILD-01. [Test design](../../testing/M1-native-byte-counters.md),
[sanitized receipt](byte-counter-conformance-2026-10-11.json).

## Result and candidates

The scoped independent counter/read/route/PF composition passed on an isolated
OpenBSD 7.9 AMD64 guest. All 4 raw-counter sources matched
independent getifaddrs before/fresh-generation/after kernel brackets, with stable
observed names/indexes/MTUs, complete source sets, exact monotonic inclusive
uint64 bounds and successful counter timestamps inside the read bracket.
Every limit-one API/CLI page, full Console page, workspace fragment and pinned
API replay passed. All five cells in each specific row, including the selected
history link, matched. The receipt contains counts/assertions/hashes only; raw
interface identities, byte values and private diagnostics are omitted.

| Repository | Executed signed revision | Selected inputs |
|---|---|---:|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | 134 |
| Console | `22772925fc12e881f426ada9960ee0156b839521` | 38 |
| Conformance | `51a7672ad726612140d2ea74cd28aa139c7edfa1` | 68 |

All 240 selected source blobs matched committed
candidates/current bytes before execution; the same closure was verified afterward.
Core/Console merge signatures were verified valid by GitHub; Conformance's SSH
signature and author DCO were verified locally. Evidence-only follow-ups preserve
executed source. This increment changes no Core/Console runtime source.

## Native source and public parity

The original Conformance base-C oracle compiled with guest `/usr/bin/cc` using
`-Wall -Wextra -Werror -O2` before baseline snapshots. Transfer was checksum
verified; source, executable, compiler, base libc, netstat and selected native
interface/socket headers are pinned in the receipt. It refuses root and all
arguments without output. Both actual native negative controls passed. The
ordinary checker invokes only its fixed fixture path as nobody, with clean
environment, bounded output and owned process-group deadline/cleanup.

The oracle uses AF_LINK if_data from getifaddrs, independently of Core's netstat
utility/parser; no product types/source/assertions are imported or copied. It
reads each interface once without summing address aliases. The complete source
is validated before printing the versioned tab frame/final count. The decoder
requires final newline, five fields per row, unique names/indexes, canonical
integers and all bounds: 2 MiB, 128-byte row, 15-byte name, positive uint16 index,
uint32 MTU including observed zero, uint64 totals and 1–4096 rows. Observed zero
MTU remains exact and is distinct from a missing/null value. A malformed/partial
read cannot supply prefix facts or guessed zeros. Source memory comes from the base API;
this is the same kernel, not an independent hardware/wire meter.

The before read completes before requesting the new generation. Counter facts
must have a ready latest result and exact success/attempt timestamps within the
bracket. Every paged section matches its summary, and every API/CLI pin preserves
page metadata, exact fact totals and successful timestamps. Each full/fragment
HTML row retains name, receive/send totals, MTU and the exact generation-bound
history link. Missing/extra/swapped/substituted rows and cross-row value presence
fail. Only view time/currently collecting may differ on replay. After-read source
sets and observed identity clues must be unchanged; any decreasing total fails.
No churn/reset retry is hidden. Stable clues do not prove interface lifetime,
and inclusive brackets are not atomic cross-interface snapshots.

Core and CLI compiled natively with pinned Go 1.27.1/CGo. Actual Console,
independent checker and component test binary were checksum-verified pure-Go
OpenBSD cross-builds. Core/CLI/Console and ordinary checker ran as nobody with
owned loopback listeners and separate private credentials. The separate aggregate
PF group used its reviewed disposable root controller/helper fixture and
unprivileged products. Checker root refusal and PF-controller unprivileged
refusal passed. Broader Core startup suites compiled only; no acceptance is
inferred from compilation.

## Gates, preservation and attempts

All 19 ordinary checks, 7 aggregate PF checks and 59 named
component tests/fuzz seed groups passed. The ordinary run also requalified all
8 IPv4 and 14 IPv6 route
rows. A receipt missing the bounded positive integer counter count, native check,
or authority/preservation flag cannot qualify. Duplicate/private receipt fields,
portable profiles and nonzero exits refuse qualification. Native component
fuzzing executed seeds only; host mutation fuzzing used seven bounded targets.

All 5 before/after snapshot comparisons passed. Native configuration,
PF, forwarding settings, started services and route topology remained unchanged;
route Ref/Use accounting alone is excluded from topology snapshots. Bootstrap
key rotation/refusal, owned product/listener shutdown, VM teardown and unchanged
base/source verification passed. Rule/service groups and prior forwarding-fault
profiles were not rerun; compatibility preparation was updated without claiming
new native acceptance for those groups.

The profile is QEMU 11.1.1 TCG on arm64, 4 virtual
CPUs and 4096 MiB, using isolated user networking, loopback SSH
and no host mounts. No live firewall/NAS/compute service was modified; no product
service was installed or enabled. This is functional VM evidence, not hardware
performance or appliance cutover qualification.

- `6de2cf846a377995a449ebf8267bf3c87ef5e823`: failed at independent-native-counter-api-cli-console-and-pages; candidate-bound private attempt retained.
- `1e143bf1885ca8fc005e7d42f3b7dd6a6b2124a2`: failed at counter-oracle-native-read-preflight; candidate-bound private attempt retained.
- `ae23cee5f113a126be474d6ffc6c76f2ed2a9c9a`: failed at counter-oracle-preflight-rejected-genuine-zero-mtu; candidate-bound private attempt retained.
- `51a7672ad726612140d2ea74cd28aa139c7edfa1`: all scoped native gates passed.

The initial full run failed at the new counter check while components, PF and
preservation passed. Two preparation-only candidates isolated the oracle's
incorrect positive-MTU assumption: the native kernel reports an observed zero
MTU, which the public contract permits. The final checker preserves that exact
zero and still rejects absent/null MTU. Preparation-only failures retain minimal
fixture error receipts and identified committed candidates; they are not full
native qualification or preservation evidence.

`make check lint test secrets go-check go-race go-fuzz` passed, including 55
Python tests, normal/pure-Go tests, vet, builds/cross-builds, race and seven
bounded host fuzz targets. Regressions reject malformed/truncated/oversized
frames, duplicate/missing/substituted sources, reset/recreation clues, wrong
MTU/timestamps/page pins, uint64 overflow/rounding and cross-row HTML mixing.
Byte-total zero, above-2^53/max uint64 and reset/recreation vectors are synthetic;
no native high-volume or induced native reset is inferred. Required foundation
and Go gates passed again for the evidence-only follow-up.

Induced native history reset/recreation/identity/timing/failure/partial cases,
complete UI missing/freshness semantics, actual browser/accessibility execution,
active-worker/collector forwarding failure, installed confinement, stress,
hardware/performance and full M1 remain open. Parent #15 remains open pending
review and the separate native history fault slice.
