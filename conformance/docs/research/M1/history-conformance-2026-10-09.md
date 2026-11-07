# Independent history conformance

Date: 2026-10-09. M1 remains in progress.

Clean signed/DCO candidates selected before building:

| Repository | Candidate |
|---|---|
| Core | `7e4a38dca3818401aed6cb321d991033c1ad2ba7` |
| Console | `491b9087f63fa4640fedccb9a23172f6c099cb2e` |
| Conformance | `8eb7e65fcfc4b2823db23970685e9473bc40c5b2` |

The [sanitized receipt](history-conformance-2026-10-09.json) records selected
source/fixture/driver hashes, executable/kernel/header hashes, toolchain/profile,
mandatory checks and isolation comparisons. Every selected source hash matched
after qualification. This evidence follow-up changes documentation only; raw
native diagnostics, private paths, credentials and inventories remain excluded.

All fourteen mandatory checks in the [test design](../../testing/M1-read-composition.md)
passed on the actual OpenBSD 7.9 AMD64 kernel. Root refusal passed separately;
the composition and independent component tests ran as nobody. All ten named
component tests and both fuzz seed runners passed. Core and CLI used Go 1.27.1
with native CGo and OpenBSD clang 19.1.7. Checksum-verified pure-Go Console,
checker and checker-test cross-builds executed in the guest. The reused fixture
also compiled Core component suites; this run does not claim those suites ran.

Native history used explicitly selected lo0 and an exact observation generation.
The independent map-based decoder checked source order/context, the bounded
window, required nullable fields, identity clues and exact continuous differences.
API and CLI history agreed. Every Console history table cell and SVG interval
matched the independent arithmetic and geometry checks. The final continuous
pair also matched separately fetched public counter/interface pages at both
source generations. These pages share Core's observation source: this establishes
composition and exact arithmetic, not an independent physical traffic meter.
A later refresh left the pinned history unchanged.

The actual compiled Console also ran against a private, owned loopback fixture
backend. Seven published synthetic history vectors exercised exact large totals,
zero deltas, reset, identity change, timing gaps, missing counters and unavailable
identity. Additional responses exercised unknown semantics. All table cells,
elapsed nanoseconds, integer-rounded receive/send
rates and SVG time/rate positions agreed. Missing/reset/unknown intervals yielded
no fabricated rates or connecting lines; genuine zero remained on the baseline.
Hostile additive text stayed escaped. A corrupted continuous delta produced 502
without a history table or chart. Fixture responses are synthetic evidence;
they do not establish induced native resets, recreation or collection failure.

History selector/authentication and absent-interface API/CLI/HTML checks passed.
After Core restart, the old history generation returned 410 through API, CLI and
HTML without falling back to current data. Existing bootstrap, authentication,
CSRF/Origin, session restart, outage/recovery and owned-listener shutdown checks
also passed. The privileged PF helper was not started; PF remained unavailable.

The four-CPU, 4096 MiB QEMU 11.1.1 TCG guest ran on an ARM64 host, without host
mounts or external egress. The public bootstrap SSH key was rotated and rejected
before baseline. Configuration files, PF rules, forwarding flags and enabled
services were unchanged. Route topology stayed unchanged; SSH activity changed
route counters. Guest teardown and unchanged base-image verification passed.

Host foundation/lint/secrets gates, fourteen Python regressions, normal/pure-Go
tests, race tests and OpenBSD cross-builds passed. Portable composition passed
twelve checks, explicitly omitting both native-only assertions. Bounded host
fuzzing passed with 100,370 envelope executions and sixteen history executions;
a separate thirty-second history/HTML expansion passed with 40,855 executions.
Native fuzz evidence covers seeds, not mutation expansion. The dependency closure
contains only Conformance packages and the Go standard library.

This is scoped current API/CLI/HTTP-table/SVG conformance. It does not establish
full M1 acceptance, browser SameSite behavior, keyboard/screen-reader/theme/
reduced-motion acceptance, privileged PF composition, independent route/PF/
physical counter accuracy, induced native failures, forwarding continuity with
IPv4/IPv6 peers, performance/resource budgets or hardware support.
