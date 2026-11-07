# Independent aggregate PF conformance

Date: 2026-10-10. M1 remains in progress.

Clean signed/DCO candidates selected before building:

| Repository | Candidate |
|---|---|
| Core | `7e4a38dca3818401aed6cb321d991033c1ad2ba7` |
| Console | `491b9087f63fa4640fedccb9a23172f6c099cb2e` |
| Conformance | `4c1d35b42a46c0ea3b59251500330e78752da9fd` |

The [sanitized receipt](pf-conformance-2026-10-10.json) records selected source,
fixture/driver, executable/kernel/header and toolchain/profile hashes/results.
All selected hashes matched after qualification. This evidence follow-up changes
documentation only. Credentials, inventories, private paths and raw diagnostics
remain excluded.

All fifteen ordinary read-composition checks and all seven independent PF checks
passed on the actual OpenBSD 7.9 AMD64 kernel. All fourteen independent component
tests and three fuzz seed runners passed as nobody. Ordinary checker root refusal
and PF controller unprivileged refusal passed separately. Core/CLI and the reviewed
helper fixture used native CGo with Go 1.27.1 and OpenBSD clang 19.1.7; verified
pure-Go Console/checker/test cross-builds executed in the guest. Reused infrastructure
also compiled Core component suites; this run does not claim those suites ran.

The explicit root fixture controller launched Core, Console, CLI and direct helper
request probes as UID/GID 32767 with no supplementary groups and a clean
environment. The helper retained its reviewed root-bind/permanent-worker-drop
fixture entry and sanitized C launcher. No packaged privileged service was installed.

Core first started with its owned helper socket absent. API, CLI and Console
reported missing PF facts without inferred disabled state or zero count. After
helper startup, root was denied, while the configured caller's fixed read succeeded.
Unknown field/operation, duplicate key, trailing JSON, oversized and passed-FD
requests were denied. A subsequent fixed read showed the helper remained healthy.

Aggregate enabled/state-count facts matched stable independent fixed
`pfctl -s info` reads bracketing refresh, API/CLI and Console checks. At most five
churn retries were allowed. Selected public sections and every PF HTML metric,
status and timestamp agreed; twenty pinned reads were unchanged. Capability,
authentication and invalid-selector checks passed with the helper attached.

Stopping only the owned helper produced a new stale native-error PF section.
Its successful facts and original fact interval were retained, OS inventory
remained ready, and the prior selected generation stayed unchanged. Helper restart
recovered the same Core process; the selected stale generation also stayed
unchanged. Core restart at the owned listener address expired the prior PF
selection with 410 in API/CLI/HTML, without current-data fallback. Console stayed
running. All owned processes were reaped, TCP listeners released and the stopped
helper socket refused connections.

The ordinary composition separately exercised the actual compiled Console against
four synthetic public PF vectors, an escaped future-status response and a numeric
state-count corruption. Exact max-uint64 strings, genuine disabled/zero values,
missing/null facts and retained stale status/times agreed with the independent
HTML oracle. The malformed numeric count produced 502 without a PF facts panel.
These are explicitly synthetic cases, not induced native counter values.

The four-CPU, 4096 MiB QEMU 11.1.1 TCG guest ran on an ARM64 host without host
mounts or external egress. Bootstrap SSH-key rotation/rejection preceded baseline.
Configuration files, PF rules, forwarding flags and enabled services stayed
unchanged. Route topology stayed unchanged; SSH activity changed route counters.
VM teardown and unchanged base-image verification passed.

Host foundation/lint/secrets gates, fifteen Python regressions, normal/pure-Go/race
tests and OpenBSD cross-builds passed. Final signed-source portable composition
passed thirteen checks. Bounded host fuzzing passed with 79,617 envelope, 21
history/HTML and 200,720 PF/public/native-text executions. Native fuzz evidence
covers seeds. Both checker dependency closures contain only Conformance packages
and the Go standard library.

This qualifies scoped aggregate PF observation/denial/recovery composition under
the [test design](../../testing/M1-pf-composition.md). PF rule counters, packaged
privileged startup, helper stress/descriptor-pressure budgets, independent
route/physical-counter accuracy, forwarding continuity with IPv4/IPv6 peers,
hardware performance, browser/accessibility acceptance and full M1 remain open.
