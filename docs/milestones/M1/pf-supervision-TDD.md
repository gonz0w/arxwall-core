# Fixed rule supervision Test Design

Status: Proposed component. Date: 2026-10-10.
Related: [ADR 0017](../../adr/0017-fixed-rule-worker-supervision.md), [M1 TDD](TDD.md).

| ID | Exercise | Required result |
|---|---|---|
| RULE-SUPERVISION-01 | Static dual-role product image through validated C startup; independent numbered PF reads | Exact native facts within independent counter bounds; no caller options |
| RULE-SUPERVISION-02 | EOF while direct child stalls; descendant retains output/PF | Three-second timeout, no facts, direct child reaped and dedicated UID empty |
| RULE-SUPERVISION-03 | More than 512 KiB, successful malformed frame, complete frame with failed exit | Distinct fixed failures, no facts, all owned processes resolved |
| RULE-SUPERVISION-04 | Successful parent with closed-output descendant; fork until EAGAIN | Canonical fixture result only after group disappearance; cap result emitted only on EAGAIN |
| RULE-SUPERVISION-05 | Independent process inventory after every case; explicit fresh normal launch | No dedicated UID survivors, lock released, counter agreement restored |
| RULE-SUPERVISION-06 | Inject preparation/read/closure/pledge/frame errors; concurrent unsupported entry | Closure before facts, no retry, no native operations on unsupported profiles |

`make native-rule-supervision` requires a clean signed candidate, all seven prior
native groups and the new supervision group. Source transfer refuses links and
missing entries, records complete input/native binary/header hashes and compares
source closure again after VM teardown. Missing/skipped tests, assertions, static
shape, prior groups or isolation evidence cannot count as success. Production
launcher compiles with native warnings as errors, but only the disposable path
variant executes. Seven static dual-role failure images have build-time selectors;
they exercise the actual supervisor library without adding production switches.

Host gates: `make check lint test secrets go-check go-race go-fuzz`. Native results
must be separately recorded and sanitized. Existing config/PF/forwarding/service
snapshots and route topology must remain stable. Temporary test-jail replacement
occurs only after resolved foreground runs, under the independent root controller.
No live gateway, installed service, public rule API, performance, adversarial
containment, kernel-hang or complete M1 acceptance claim follows from these tests.
