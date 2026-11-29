# Native counter failure and history composition

Date: 2026-10-11 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-history-failures.md),
[Conformance #51](https://github.com/gonz0w/arxwall-conformance/issues/51),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[arxwall-conformance PR #52](https://github.com/gonz0w/arxwall-conformance/pull/52),
[sanitized receipt](history-failure-conformance-2026-10-11.json).
Traceability: M1-002/003/005/008/009; FAIL-01, COUNTER-01, CONTRACT-01,
NOCHANGE-01 and BUILD-01.

## Result and candidates

The actual native CGo Core retained successful counter inventory after induced
private-jail failures, while its history recorded null totals/delta and explicit
counter-unavailable gaps. Available native interface facts survived the partial
generations. Same-Core native recovery established a baseline before continuous
rates resumed. The independent checker verified selected API/CLI counter and
history responses, every compiled Console full/fragment history row and SVG
segment, source identity/intervals and pinned generations. No slope crossed a
failure, and missing facts were never replaced with zero.

| Executed repository | Exact revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `b28d84126124ebcc17b503a904a12b5598332865` | SSH signature and DCO verified |

All three candidates were clean and frozen before execution. The selected
closure contains 246 files: Core 134, Console 38 and Conformance 74. Every selected current
file was compared with its executed committed blob before and after the run.
Evidence-only follow-up preserves this exact executed source closure.

The reference was OpenBSD 7.9 AMD64 under QEMU 11.1.1 TCG on Darwin ARM64,
4 guest CPUs and 4096 MiB. Go 1.27.1 was pinned.
Core and CLI were built with native CGo; Console/checkers/components were
checksum-verified pure-Go cross-builds actually executed on the target kernel.
Startup lifecycle/product suites were compiled only. Host race and bounded fuzz
runs are separate from native component fuzz seed execution.

## Mandatory outcomes

All 63 named independent component Test/Fuzz seed groups, 19 ordinary
composition checks, seven aggregate PF checks and seven new history failure
checks passed. Ordinary composition independently bracketed all
four kernel counter sources and all eight IPv4 / 14 IPv6 routes.
The receipt preserves every required check/test name and exact source/native/
executable fingerprints.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

The root controller changed only the fixed private jail wrapper's mode/execute
permission. Core, CLI, Console and getifaddrs reads used UID/GID 32767 without
supplementary groups. Initial execute denial produced missing inventory with
null fact metadata and explicit lo0 history gaps; a never-observed name remained
404. Timeout exercised the actual collector deadline. Partial mode emitted
actual native netstat rows, then an explicitly synthetic malformed suffix with
exit zero; the whole attempt was rejected. Later denial preserved exact rows,
successful fact times and counts separately from the new failed attempt.

Fresh successful counter pages, including recovery, matched timestamped
before/after getifaddrs brackets. Exact selected lo0 totals/identity/intervals
matched source pages. Recovery started a baseline with null delta; the next
eligible pair resumed exact integer differences and elapsed nanoseconds. Old
selected windows remained immutable. Only read-time section freshness may age;
source facts, attempts and history samples remain pinned.

## Preservation, authority and cleanup

Ordinary checker root refusal, kernel counter probe root/argument refusals,
aggregate PF controller unprivileged refusal and the new history controller's
unprivileged refusal passed. Bootstrap-key refusal, owned product reaping and
listener rebinding passed. Every copied jail executable/library and the original
guest netstat retained its fingerprint; the wrapper returned to native mode and
0555 permissions, and the jail credential was removed.

The required real ifconfig jail preflight and its unprivileged/argument refusals
passed before the native Go build. Resolver/hosts/services files and their
existing parent directory were copied read-only for base unveil requirements;
originals and copies were fingerprinted and never exported as raw contents.

All five configuration/PF/forwarding/route-topology/service-name comparisons
passed. Raw route-use/reference hashes can differ as reads/traffic occur; the
separate topology comparison passed. VM teardown, immutable baseline and source
closure verification passed. No native interface, clock, original guest
executable or live lab configuration was changed, and no persistent service was installed.

Host `make check lint test secrets go-check go-race go-fuzz` passed, including
57 Python tests, normal/pure-Go tests, OpenBSD cross-builds, race and seven bounded
fuzz targets. A separate compiled-Console diagnostic used a public synthetic
one-point initial missing history and verified unavailable cells/no invented
chart; it is not a native kernel claim.

## Attempts and corrections

- Attempt 1, `4741a77cf7336ba5a7561085c33cdb59a94b2167`: failed at `history-initial-denial-missing-not-zero`; retained at its actual candidate.
- Attempt 2, `3a1fe6c634f8aec0922fc36bc5c344d478db6623`: failed at `history-initial-denial-missing-not-zero/interface-state`; retained at its actual candidate.
- Attempt 3, `b28d84126124ebcc17b503a904a12b5598332865`: all scoped qualification gates passed.

The first frozen attempt passed its 62 components, ordinary/PF composition,
all preservation comparisons, jail restoration and VM/base/source cleanup, but
failed the initial missing-counter group. It did not qualify. Review corrected
named-versus-decoded JSON map comparison and made retention checks compare the
actual public `page.items` rather than an absent top-level table key. New wire-
envelope regressions reject missing/substituted/duplicate/retimed sources and
preserve exact uint64 strings and genuine synthetic zero. Bounded assertion
substages localize refusals without publishing native inventories. The second
frozen attempt passed its 63 components and ordinary/PF/preservation/cleanup
gates, but localized the initial failure to unavailable jail interface facts.
The jail lacked the parent/files for base ifconfig's unveil paths. The corrected
fixture copies read-only resolver/hosts/services files and checks the actual
unprivileged base read before long Go builds. No product candidate changed.
Failed raw receipts remain private; the public attempt record contains only fixed stage,
candidate and aggregate preservation outcomes.

## Remaining acceptance

This qualifies selected lo0 history under explicit private-jail execute denial,
three-second timeout and native-prefix/synthetic-suffix malformed output, with
same-Core recovery. It does not induce native counter reset, interface
recreation/identity changes, clock/timing changes or high-volume zero history.
Synthetic reset/zero/high-total regressions retain their separate scope.

The kernel bracket is independent of netstat's utility/parser, not an external
wire meter, atomic snapshot or proof of interface lifetime. Rule/service and
forwarding-fault profiles were not rerun. Browser-engine/accessibility, sustained
resource budgets, hardware throughput and full M1 qualification remain open.
Parent #15's second criterion and full M1 acceptance remain open. No product
injection option, new runtime dependency, installed service or live lab change
is introduced.
