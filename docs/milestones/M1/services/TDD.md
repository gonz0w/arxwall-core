# Base-service observation Test Design

Status: Design reviewed in [Core PR75](https://github.com/gonz0w/arxwall-core/pull/75) (merged 2026-10-10). Date: 2026-10-10.
Traceability: [SVC-001–SVC-006](README.md), M1-001–M1-005, M1-007, M1-009;
EW-005, EW-009, EW-010, EW-014. Contract: [services v1](../../../contracts/services-v1.md).

| Test ID | Level and oracle | Required outcome |
|---|---|---|
| SVC-R01 | Native research, direct KERN_PROC versus fixed ps | Non-root reader sees synthetic root/other-user processes and distinguishes stopped/zombie states; partial kernel output is rejected. |
| SVC-R02 | Native research, renamed synthetic executable | Accounting-name matching cannot establish executable/service identity; no health assertion follows. |
| SVC-P01 | Collector unit/native | Exactly the fixed path/arguments, clean env/stdin, non-root/profile/OS gate, one shared worker/deadline; no rcctl, shell or caller command. |
| SVC-P02 | Parser/property/fuzz | All 12 rows sorted; multiple/privilege-separated names count separately; zero after complete read, T/Z counts included; suffix/CPU/name-space handling. Unknown state, invalid/control/truncated text fails. |
| SVC-P03 | Denial/resource unit/native | Output, line, record and count boundaries at/over cap; timeout/cancel, nonzero exit, permission denial and noisy/blocked children return explicit failure, no partial or zero facts; owned-group cleanup and descriptor/reap checks. |
| SVC-C01 | Cache ownership/scheduler/race | Deep copies, independent section failure, cancellation/deadline projection, stale retention with original times, missing prior facts, 30-second boundary, eight-generation eviction, refresh coalescing; no overlapped collection. |
| SVC-A01 | Public contract/API/CLI | Exact shapes/vectors; auth/authority/header/method/path/body gates, rejected name/PID/probe/paging/duplicates before cache, pinned/expired/pending statuses, one original CLI response, no native request-time execution. |
| SVC-A02 | Compatibility | Existing summary/status bodies remain unchanged; current clients pass; older Core unknown resource handled explicitly by new consumers. |
| SVC-N01 | Independent Conformance native composition | Observe isolated matching/nonmatching/renamed/stopped/zombie fixtures, derive counts independently, never infer enabled/health, exercise missing/stale/denied/timeout/expired reads through actual API/CLI. |
| SVC-U01 | Console full/fragment/accessibility | Public data only, explicit unknown health/enablement and local scope; escaped names, exact counts/source times, stale/missing; keyboard/no-JS/light-dark/reduced-motion parity; optional absence isn't an alarm. |
| SVC-N02 | Native preservation/stress | Exact source/tool/header hashes and signed candidates; no config/routes/PF generation/forwarding/service changes, teardown; sustained process churn/maximum population, RSS/CPU/fd/child counts with numeric budgets and no overlap. |

The primitive research deliberately executes only disposable synthetic fixture
processes. It establishes neither the production runner/parser's resource bounds
nor collection/cache/API/CLI composition. Host-side guard tests validate source
selection and fail-closed receipt promotion; mocks cannot establish native support.
Public vectors are synthetic examples, not an independent oracle or acceptance.

Implementation receipt must identify full commits and selected source hashes,
compiler/Go/CGo/OS/patch/emulator/hardware profile, execution identity, each actual
test/outcome and the unexecuted cases. No raw inventories/diagnostics or secrets
in public evidence. Measure end-to-end deadline/cleanup and numeric resource
budgets before claiming SVC-N02; a successful primitive run does not supply them.

Use the reviewed [M1 Test Design](../TDD.md) gates and repository mandatory checks.
Portable race/fuzz and cross-build are required where applicable but never stand
in for native runtime or independent acceptance. The full M1 forwarding gate and
functional-health/intent design remain open after this presence slice.

The [Core runtime receipt](../../../research/M1/service-observations-2026-10-10.md)
records the exact signed collector/cache/API/CLI candidate, actual component
checks, failed test-harness attempts and remaining acceptance. Independent
Conformance, Console and full M1 gates remain separate.
