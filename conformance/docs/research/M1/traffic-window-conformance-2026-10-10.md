# Independent ordinary traffic-window conformance evidence

Date: 2026-10-10. Result: scoped native pass; complete M1 remains open.
Related: [Test Design](../../testing/M1-traffic-window.md),
[sanitized receipt](traffic-window-conformance-2026-10-10.json),
[Conformance #29](https://github.com/gonz0w/arxwall-conformance/issues/29),
[parent #19](https://github.com/gonz0w/arxwall-conformance/issues/19).

| Candidate | Qualified signed/DCO implementation revision |
|---|---|
| Core | `aa7129bcdeb0d04989e5b6702c7c0a6765bea6ad` |
| Console | `901dd05c63f6ddd9cbb300b9c77d89d29511861a` |
| Conformance | `b5e04663e852a2afceaa075f6afa1fde71132a2b` |

Core has only workflow/documentation changes over reviewed main; its runtime is
unchanged by this increment. All selected inputs matched candidate Git blobs and
were rechecked after qualification. This receipt-only follow-up changes no
selected source or executable input. Private diagnostics and credentials remain
ignored; the JSON records bounded identifiers/hashes and required outcomes only.

The native profile is OpenBSD 7.9 AMD64 under QEMU 11.1.1 TCG on ARM64, four CPUs,
4096 MiB, isolated loopback SSH and no host mounts. Core/CLI were compiled with
native Go 1.27.1/CGo; checksum-verified Console/checkers were pure-Go cross-builds.
28 independent component tests/fuzz seeds, 17 ordinary
composition checks and 7 aggregate PF checks passed. Ordinary checker
root refusal and PF-controller unprivileged refusal passed. All services and
credentials were owned, separate and disposable.

The actual compiled Console consumed nine public fixtures (seven published
vectors plus unequal-duration and identity/overlapping-clock cases). Independent
integer quotient/remainder rounding, cross-multiplied peaks and partitioned
endpoint coverage checked all summary fields, sums above uint64, zero versus
unavailable, per-identity runs, gaps and boundary exclusions. Every source row
and selection link was checked. Cropped full/fragment workspaces were identical;
SVG geometry was independently derived. Reload/reset/current links retained or
explicitly removed the pin as specified; presentation selectors never reached
Core and each valid/unavailable view made one history read. Malformed selectors
made none. Absent/outside-window sources and unavailable windows erased old
facts without fallback. Real native counter-page/history parity and restart
expiry remain separate mandatory checks from these synthetic arithmetic cases.

The aggregate PF group checked missing/native/stale facts, helper authority,
outage/recovery and restart expiry using independent native reads. The labelled
rule controller group was not rerun; its existing receipt remains attached to
its named older candidates. Current synthetic labelled-rule regressions still
passed in the ordinary group.

Host required repository checks, 17 Python regressions, normal/pure-Go/race tests,
OpenBSD cross-builds, four bounded fuzz targets and fifteen portable composition
checks passed. The final history fuzz run recorded 25 executions in ten seconds;
these bounded runs and native fuzz seeds do not establish exhaustive coverage.

Configuration, PF, forwarding and service snapshots stayed unchanged; route
topology stayed unchanged. Bootstrap-key rejection, owned-process/listener
shutdown, source closure, VM teardown and base-image comparison passed. No live
gateway, NAS/compute service or persistent product service was modified.

Enhanced charts/data/CSP, browser execution matrix, screen reader, independent
forwarding continuity, resources/performance, packaging and appliance acceptance
remain open. This receipt qualifies read-only disposable composition only.
