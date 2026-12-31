# M1 Test Design

Status: Proposed. Related: [requirements](PRD.md), [engineering design](EDD.md).
TDD means Test Design Document; the implementation workflow uses behavioral tests.

## Acceptance matrix

| Test ID | Exercise | Required result |
|---|---|---|
| NATIVE-01 | Known disposable OpenBSD interfaces/routes/PF fixture | Actual native facts match independent commands; source/version receipts retained |
| PARSE-01 | Empty, truncated, overflow, changed-format, duplicate and oversized native output | Bounded handling; explicit errors; no fabricated facts |
| COUNTER-01 | Counter decrease, interface recreation, missing/delayed samples | Gap/reset shown; no negative or fabricated throughput |
| FAIL-01 | Unsupported capability, denied read, timeout, native error and partial generation | Distinct honest section statuses; valid data remains usable |
| PRIV-01 | Wrong local UID, direct helper socket, unknown operation, argument/path injection, passed FD | Denial, no execution/write, bounded diagnostics |
| NOCHANGE-01 | Before/after native config/route/service/PF generations and fixture traffic | No configuration changes or forwarding interruption |
| AUTH-01 | Missing/wrong/expired credential, login flood, session fixation/logout/restart | Consistent denial, bounded resources, revocation and no secret leakage |
| HTTP-01 | Non-loopback bind, hostile Host/Origin, missing CSRF, cross-site forms and hostile resource names | Bind refused, requests denied, escaped output |
| CONTRACT-01 | Independent JSON client, CLI and Console use same observation and page boundaries | Same generation/data/errors; no mixed pagination or access bypass |
| UI-01 | Keyboard/no-JS/light-dark/reduced-motion/narrow viewport/screen reader/manual chart review | Usable pages, stable focus, semantic labels, gaps and development status visible |
| LIMIT-01 | Concurrent refresh/read requests, large inventory, noisy helper and stalled command | One collection, deadlines/output/sample caps, no leaked child process |
| PERF-01 | Declared small and stress fixture under concurrent clients | Measure p95/RSS/CPU versus proposed budgets; state hardware/limitations |
| RESTART-01 | Restart/kill Console, Core and helper during traffic/collection | Existing forwarding remains; sessions/cache recover as specified |
| BUILD-01 | Fresh pinned setup, source pairs, OpenBSD build and explicit startup | Reproducible inputs, independent contract client, exact native receipts |

## Levels and fixtures

The [proposed service-presence Test Design](services/TDD.md) scopes passive
process observations separately from functional health and configured intent.
Its primitive experiment does not close the native/component acceptance rows.
The [functional service-health Test Design](service-health/TDD.md) proposes the
next native authority/semantics experiment and subsequent contract, consumer,
failure and preservation gates. Its cases are unexecuted and do not qualify
functional health or change services v1.

Unit tests cover parser boundaries, counter calculations, cache lifecycle,
validation, escaping, session protections and generation/error semantics.
Property/fuzz tests target native parsers and untrusted contract fields, with
bounded runs and retained regression seeds. Component tests use fixed executable
fixtures and wrong-user/socket/timeout cases, not the operator's host facilities.
Conformance stays black-box: no Core package imports or private implementation
assumptions. It compares observable behavior against the contract vectors.

Native tests use a disposable OpenBSD 7.9 AMD64 gateway plus independently
controlled source/destination peers and separate management path. Exercise IPv4
and IPv6, fresh and established flows, and pre-existing unmanaged rules. A failed
management process never changes the native fixture. Capture command receipts
and configuration/state snapshots with secrets/private host data redacted.

### OpenBSD 8.0 qualification for issue 43

For [#43](https://github.com/gonz0w/arxwall-core/issues/43), use a fresh
OpenBSD 8.0 AMD64 gateway with the same peers and isolation. Run the full
applicable matrix on the intended kernel and patch set. Do not reuse 7.9
passes, change the original pinned VM or assume support from the package.

For NATIVE-01 and PARSE-01, require the production collector to return
the correct identity and independently verified interface, counter, route
and process observations. Include populated dual-stack fixtures, partial
and denied results, unknown releases and concurrent cleanup. A test that
calls a parser directly cannot pass this gate.

For aggregate PF status, see the [8.0 test scope](pf-helper-TDD.md#openbsd-80-aggregate-status).
Keep the normal command cleanup and rule-worker requirements in force.

## Test gates and reporting

Local foundation gates: make check lint test secrets go-check. Product PRs add
appropriate Go unit/race/parser-fuzz and contract gates. M1 exit requires all
matrix cases, native no-change/restart/privilege tests and manual UI acceptance
at an identified Core/Console/Conformance candidate set. Do not declare completion
from cross-builds or synthetic fixtures. Actual native performance remains a
separate named hardware profile even when VM functional acceptance passes.

Do not collect production packets, real VPN keys or actual appliance configuration
as fixture data. Dispose of test networks, users and generated credentials after
runs. Tests must distinguish skipped capability from successful acceptance.
