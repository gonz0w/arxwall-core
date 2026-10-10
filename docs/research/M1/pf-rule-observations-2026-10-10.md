# Native cached PF rule observations — 2026-10-10

Status: Qualified scoped development composition at `5f1349dc867255ceda28fa5c1f791677a3f58fb9` after the
required disposable native gates. Related: [ADR 0020](../../adr/0020-pf-rule-observations.md),
[Test Design](../../milestones/M1/pf-rule-observations-TDD.md),
[public contract](../../contracts/pf-rules-v1.md), and
[redacted machine receipt](pf-rule-observations-2026-10-10.json).

## Candidate and profile

The signed candidate above was clean before qualification. Its `158`
source inputs match both the tested files and their Git objects; the public
receipt identifies exact paths and SHA-256 values. A subsequent documentation
commit adds this evidence without changing those compiled inputs.

Profile: disposable OpenBSD 7.9 AMD64, Go 1.27.1 with CGo, base clang 19.1.7,
QEMU 11.1.1 TCG on macOS ARM64, four vCPUs and 4096 MiB. The receipt records the
pinned base image, kernel/command hashes and fourteen installed patches. This is
an identified experimental patch profile, not current-errata release or hardware
qualification. Private credentials and raw counters/config/process output remain
in ignored private receipts.

Production Core and the fixed C listener/entry variants compiled natively.
Execution used the literal `arxrulefixture` Core socket and existing disposable
C path variants. Core/CLI ran with real/effective UID/GID 65534; the one-shot
worker retained its exclusive experimental UID/GID 32765. No accounts, services
or production namespaces were provisioned.

## Results

All fifteen native probe groups passed: the preceding ten binding/helper/rule/
worker/startup/supervision/transport/listener groups plus fixed-client namespace,
cache, management, command and actual composition groups. Required named tests
and fixed assertions were checked; a zero exit with missing assertions cannot
qualify a run. Host foundation checks, 67 Python tests, Go format/vet/unit,
CGo-disabled tests, OpenBSD cross-builds, whole-suite race and all eight bounded
fuzz targets passed.

- The fixed client refused unsafe directory/socket owners, groups, modes,
  symlinks, regular-file substitution and absence with explicit error classes.
  Existing connected peer/ancillary/EOF/budget and caller refusal checks passed.
- Actual labelled main-ruleset totals fell within independent numbered `pfctl`
  before/after bounds; public API, summary and original-JSON CLI agreed. Explicit scope/scanned counts,
  duplicate labels, exact generation-bound pages and cached reads agreed.
- Stopping the owned listener retained successful rule facts as stale while
  independent OS inventory remained ready. Prior generation facts stayed stable;
  explicit fixture-controlled socket removal/restart resumed observations.
- A compile-time failed child caused listener fail-stop with a retained `!`.
  Core kept stale observations and did not replace the socket or clear the
  journal. After explicit fixture socket removal, listener restart still refused.
- Core signal shutdown released its management listener. Restart expired prior
  generations and exposed missing rule facts while the retained journal stayed
  unchanged. Missing results did not become zero/empty/disabled values.

Before/after comparisons of base configuration, PF rules/enabled status,
forwarding controls, routes and enabled services were unchanged within their
recorded scope. Bootstrap credentials were rotated and rejected; the owned VM
was torn down and the pinned base image hash was unchanged. These comparisons
are separate from independent forwarding-continuity acceptance.

## Rejected candidate

`8221b6f4b7b005bf8dd171c2579f666688209df6` passed fourteen groups but failed
the final composition probe at its oracle comparison. It required equal counters
before and after issuing HTTP reads, whose loopback traffic itself increments
PF evaluation totals. That receipt is excluded from qualification. The corrected
probe uses conservative monotonic bounds around the separate native collection
interval, with regression cases for precision, resets and mismatched rows. The
cache freshness fixture also now shares its controlled clock across both caches.
The final candidate reran all fifteen groups; no earlier partial result is reused.

## Limits and next work

This is explicit foreground development composition. Configured capability does
not assert current listener health, and a completed reply can precede later
listener failure. Existing unpledged-worker, same-UID/process-group escape,
uninterruptible-kernel, fatal-cleanup-watchdog and power-loss limits remain.
Core supplies no automatic privileged recovery or interlock reconciliation.

Only labelled main-ruleset rows are available. Nested anchors, unlabelled policy,
complete effective access, reload identity and rule history/rates remain outside
this contract. Console rule views, independent Conformance, installed services,
base-service observations, hardware/performance and full M1 acceptance remain
subsequent work. No live gateway/NAS/compute configuration was used or changed.
