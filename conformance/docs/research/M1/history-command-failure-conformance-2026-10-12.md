# Native counter output limits and nonzero exit

Date: 2026-10-12 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-counter-command-failures.md),
[Conformance #65](https://github.com/gonz0w/arxwall-conformance/issues/65),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[Core #43](https://github.com/gonz0w/arxwall-core/issues/43),
[sanitized receipt](history-command-failure-conformance-2026-10-12.json).
Traceability: M1-002/003/005/007/008/009; FAIL-01, LIMIT-01, COUNTER-01,
CONTRACT-01, NOCHANGE-01 and BUILD-01.

## Result and executed candidates

The owned private-jail fixed wrapper emitted actual copied OpenBSD netstat counter
rows, reaped that child and then generated three separate faults: fixed 8 MiB
stdout, fixed 8 MiB stderr, or exit 42 after the valid native prefix. Native private
preflights independently observed each complete prefix/payload/exit combination
and the wrong-user/extra-argument refusals. Only fixed booleans were exported;
private native inventories and generated streams remain outside Git.

Both oversized streams produced public `limit-exceeded`; exit 42 produced
`native-error`. Valid native prefixes did not replace earlier successful facts.
Each selected attempt had its actual interval within the six-second native
allowance for the public three-second command budget. Raw rows/counts/fact times
remained exact, while new lo0 history points had the failed status/interval,
available interface identity, `counter-unavailable` and null totals/delta.
Pinned original-JSON CLI, API and compiled Console full/fragment table/source/SVG
agreed after each fault, including unchanged older selected windows apart from
permitted read-time freshness aging.

After each new fault, public completion was observed, then only the owned Core
was stopped. Native ps verified expected UID/GID 32767, stopped state and no
direct children before same-process resumption. No HTTP calls occurred while it
was stopped. This qualifies the observed owned direct-child cleanup, not arbitrary
orphan discovery, sustained resources or concurrent-reader stress.

Existing fixed restoration recovered actual counters within independent
getifaddrs lower/upper brackets. Exactly the first recovered publication was a
baseline with null delta; subsequent continuous source differences and elapsed
nanoseconds were exact, with no slope across the failure. Earlier history,
identity, timing, MTU, flags and owned zero/recreation checks also passed.

| Executed repository | Revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `546dc97371867828b56e816f3721226904a3836f` | SSH signature and author DCO verified |

All candidates were committed, clean and frozen. All 266 selected
source files (Core 134, Console 38, Conformance
94) matched executed committed/current blobs before and after
execution. An evidence-only follow-up preserves the entire executed source closure.

OpenBSD 7.9 AMD64 ran under QEMU emulator version 11.1.1 TCG on Darwin ARM64,
with 4 CPUs and 4096 MiB. Pinned Go 1.27.1 built
Core/CLI natively with CGo. Checksum-verified pure-Go Console/checker/component
cross-builds actually executed on OpenBSD. Core startup suites compiled only;
native fuzz ran seed corpora. Host race/fuzz evidence is separate.

## Mandatory outcomes

All 98 native component Test/Fuzz seed groups,
19 ordinary read checks,
7 aggregate PF checks and 28 ordered
history checks passed. Ordinary composition independently compared
4 raw counter rows, 8 IPv4 routes
and 14 IPv6 routes. Exact names and hashes are in JSON.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-stdout-limit-gap-retained-facts-and-pinned-views`: passed.
- `history-stderr-limit-gap-retained-facts-and-pinned-views`: passed.
- `history-nonzero-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-owned-core-pause-native-timing-gap-and-pinned-views`: passed.
- `history-timing-recovery-continuous-deltas-without-gap-bridge`: passed.
- `history-identity-denied-native-counters-retained-inventory-no-slope`: passed.
- `history-identity-repeated-denial-preserves-null-clues-and-pinned-views`: passed.
- `history-identity-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-native-mtu-change-exact-first-identity-gap`: passed.
- `history-native-changed-mtu-continuous-deltas-and-pinned-views`: passed.
- `history-native-mtu-restoration-gap-and-continuous-resumption`: passed.
- `history-native-flags-change-exact-first-identity-gap`: passed.
- `history-native-changed-flags-continuous-deltas-and-pinned-views`: passed.
- `history-native-flags-restoration-gap-and-continuous-resumption`: passed.
- `history-initial-identity-denial-first-native-counter-publication`: passed.
- `history-initial-identity-repeated-denial-no-inherited-inventory`: passed.
- `history-initial-identity-first-recovery-baseline-and-continuous`: passed.
- `history-native-created-interface-first-zero-baseline`: passed.
- `history-native-disappearance-exact-first-missing-gap`: passed.
- `history-native-repeated-absence-null-facts-and-pinned-views`: passed.
- `history-native-recreation-baseline-and-continuous-zero-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

## Authority, restoration and preservation

Products and independent native reads ran as UID/GID 32767 without supplementary
groups. Only the owned private-jail wrapper mode/execute bit was changed for the
new faults; fixed table-zero route operations continued directly to copied native
netstat. Fixed preflight dropped groups/identity before counter execution and
refused wrong-user/extra arguments. Generated payloads have fixed bounds, stream
and bytes; no executable/path/argv/size/descriptor selectors were added to products.
The native prefix child was synchronously reaped before output or exit injection.

All mandatory authority/refusal, jail/image/library/tool hashes, credential/state
absence, configuration/PF/routes/forwarding/service-name snapshots, bootstrap
refusal, owned process/listener cleanup, VM teardown, immutable base and source
gates passed. Wider pre-existing native lo0 MTU/flags and owned lo1 recreation
fixtures restored complete original interface/lo0 hashes and removed their owned
interface/marker. Public evidence contains fixed names/counts/hashes and sanitized
receipts, with no raw traffic/counters/inventory, credentials, keys or private paths.

## Host checks and scope

`make check lint test secrets go-check go-race go-fuzz` passed: 59 Python tests,
portable independent regressions, signed/DCO validation and seven bounded fuzz
targets. Final Go checks/race and the exact six-second-boundary regression passed.
The widened 28-check receipt requires a distinct command-failure kind and a
mandatory fixed-emission/authority gate. Historical 25-check receipts retain their
actual candidate scope and cannot qualify this profile, even when retagged.

The new failures are actual native command execution through a test-only copied
wrapper, not naturally occurring kernel/device failures. Selected source and
public-view agreement do not establish atomicity, interface lifetime or an
external wire meter. Unsupported-platform/confinement cases, concurrent helper/
read pressure, sustained resource budgets, physical NICs, hardware throughput,
forwarding-fault requalification, browser/accessibility, nonzero native counter
reset, other identity/clock cases and full M1 acceptance remain open. Parent #15,
Core #43 and full M1 are not closed by this scoped evidence. Products stay
read-only; no dependency, installed service or live gateway/NAS/compute change.

The first frozen candidate reached recovery but failed the existing checker’s
hardcoded permission-denied predecessor assumption after the new final native-error
case. Its component/read/PF and all emission, restoration, preservation, VM/base
and source gates passed. The signed repair specifies the expected predecessor
status explicitly and adds exact-status/first-baseline regressions; it preserves
all native bracket, adjacency, prefix and null-delta requirements. The failed
candidate/stage/gates remain in the receipt; only the passing rerun qualifies.
