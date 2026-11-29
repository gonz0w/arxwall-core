# Native delayed-sampling history composition

Date: 2026-10-11 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-history-timing.md),
[Conformance #53](https://github.com/gonz0w/arxwall-conformance/issues/53),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[arxwall-conformance PR #54](https://github.com/gonz0w/arxwall-conformance/pull/54),
[sanitized receipt](history-timing-conformance-2026-10-11.json).
Traceability: M1-002/003/005/008/009; COUNTER-01, FAIL-01, CONTRACT-01,
NOCHANGE-01, RESTART-01 and BUILD-01.

## Result and candidates

The owned unprivileged native CGo Core was independently observed stopped before
and after a fixed 35-second pause, with the expected real/effective UID and GID
and no collector children. The same process resumed. Its exact first post-pause
publication retained actual native raw counter totals and matching identity,
with a greater-than-30-second sampling separation, explicit timing-gap and null
delta. The existing window was its exact unchanged prefix. Every subsequent
eligible pair through the selected recovery generation resumed exact differences
and nanosecond separation without a slope across the gap.

The independent checker matched source counter/interface pages, actual CLI,
compiled Console full pages and HTMX fragments, all history table cells/source
links/SVG segments and pinned pre-pause/gap replay. Initial/retained execute
denial, actual timeout, native-prefix/synthetic-suffix malformed output and
same-Core baseline/continuous recovery also passed in this wider profile.

| Executed repository | Exact revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `955bb389d52c3a9e2e26676abf6cb9ce379a9591` | SSH signature and DCO verified |

All three candidates were clean and frozen before execution. The selected
closure contains 248 files: Core 134, Console 38 and Conformance 76. Every selected
current file matched its executed committed blob before and after native execution.
Evidence-only follow-up preserves this exact executed source closure.

The reference was OpenBSD 7.9 AMD64 under QEMU 11.1.1 TCG on Darwin ARM64,
with 4 guest CPUs and 4096 MiB. Go 1.27.1 was pinned.
Core/CLI were native CGo builds. Console/checkers/components were checksum-
verified pure-Go cross-builds actually executed on the target kernel. Core
startup suites were compiled only. Native component fuzz runs seed corpora;
host race and bounded fuzz have separate evidence.

## Mandatory outcomes

All 68 named independent component Test/Fuzz seed groups, 19 ordinary composition
checks, seven aggregate PF checks and nine history fault/timing checks passed.
Ordinary composition independently bracketed all four kernel counter sources
and all 8 IPv4 / 14 IPv6 routes. Every required check/test name and exact source/
native/executable fingerprint is preserved in the sanitized receipt.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-owned-core-pause-native-timing-gap-and-pinned-views`: passed.
- `history-timing-recovery-continuous-deltas-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

The lower kernel counter bracket was taken while Core was still stopped. After
SIGCONT, a completed publication was required and the exact next ID in the same
context was selected. The pending periodic tick and requested refresh can both
execute; neither a newer latest point nor a racing in-flight collection can
substitute for the first post-pause sample. Its complete native counter page
and collection interval matched before/after getifaddrs brackets. History totals,
identity and intervals matched the selected source pages exactly.

The next selected native generation had its own kernel bracket. Every
intermediate periodic/requested-refresh pair was checked against pinned public
raw counter/interface pages and exact arithmetic, and each selected history
was checked through CLI and full/fragment Console. A valid last pair cannot
hide an invalid first recovery. The gap and its full prefix remained unchanged
in the newer view. Old selected views remained pinned, allowing only read-time
section freshness to age.

## Preservation, authority and cleanup

Only the fixed private jail's wrapper mode/execute bit and the explicitly
launched owned Core process were controlled. Core, CLI, Console and independent
getifaddrs reads used UID/GID 32767 with no supplementary groups. Process state
reads did not grant signaling authority over discovered PIDs. Native `ps`
state/authority fields and its actual executable hash were recorded; raw PID
rows were never exported.

Ordinary checker root refusal, kernel counter probe root/argument refusals,
aggregate PF controller unprivileged refusal and history controller unprivileged
refusal passed. Real jail ifconfig preflight and its authority/argument refusals
passed before native Go builds. Bootstrap-key refusal, owned product reaping and
listener rebinding passed. All copied jail images/libraries, original guest
netstat and ps and original/copied resolver/hosts/services files retained their
fingerprints. The wrapper returned to native mode and 0555 permissions; its
credential was removed. No native clock/interface/counter/configuration or
original guest executable was modified, and no persistent service was installed.

All five configuration/PF/forwarding/route-topology/service-name comparisons
passed. Mutable route-use/reference hashes can differ as observations run;
the separate native topology comparison passed. VM teardown, immutable baseline
and source closure verification passed. This single guest preserves forwarding
configuration but does not measure peer traffic during Core suspension.

Host `make check lint test secrets go-check go-race go-fuzz` passed, including
58 Python tests, normal/pure-Go tests, OpenBSD cross-builds, race and seven bounded
fuzz targets. Independent regressions exercise exactly 30 seconds and 30 seconds
plus one nanosecond, genuine synthetic zero, high-value decreases, altered
prefixes/context/sequence, identity changes, absent/malformed facts, overlapping
intervals and invented differences. Actual-state parser vectors and cancelled
pause/nonwrapping generation tests exercise fixture boundaries. These synthetic
vectors are separate from the actual observed native delayed sample.

## Attempts

- Attempt 1, `955bb389d52c3a9e2e26676abf6cb9ce379a9591`: all scoped qualification gates passed.

## Remaining acceptance

This qualifies selected lo0 delayed native sampling via fixed owned-process
suspension and real elapsed time, plus the earlier counter failure/recovery
profile at these exact candidates. Native counter resets, interface recreation/
identity changes, backward/overlapping clock adjustments and high-volume zero
history remain separate. Historical seven-check receipts retain their original
candidate scope; the current profile requires all nine fault/timing checks.

Kernel brackets are independent of netstat's utility/parser, not an external
wire meter, an atomic snapshot or proof of interface lifetime. Forwarding under
suspension, rule/service and forwarding-fault requalification, browser-engine/
accessibility, sustained resource budgets, hardware throughput and full M1
remain open. Parent #15's second criterion remains unchecked. No product
injection selector, new runtime dependency, installed service or live lab
change is introduced.
