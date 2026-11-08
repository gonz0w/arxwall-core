# M1 independent aggregate PF descriptor pressure and idle cleanup

Status: scoped native qualification passed at the exact candidates in the
[native evidence](../research/M1/pf-descriptor-pressure-conformance-2026-10-12.md).
Scope: Conformance #69, bounded child of Core #43, related Conformance #17.
Requirements: M1-002/005/007/009; PRIV-01, LIMIT-01, CONTRACT-01, NOCHANGE-01,
BUILD-01 in Core's M1 PRD/EDD/Test Design and helper Test Design.

The explicitly owned disposable OpenBSD 7.9 AMD64 guest runs actual native CGo
Core/CLI and aggregate helper plus the compiled pure-Go Console/checkers. No Core
package is imported. Only fixed private helper probes are added; no product
operation, dependency, service installation or live appliance change is involved.

The existing seven aggregate PF composition checks remain mandatory. Two checks
are inserted after native PF/public parity and before the existing outage/restart:

| Check | Required behavior |
|---|---|
| pf-helper-repeated-descriptors-cleanup-and-pinned-facts | Sixteen authorized requests, each passing 64 distinct sender descriptors, yield no-fact invalid-request replies; sender files remain usable, fixed valid reads succeed after every round, native helper descriptor slots return exactly to the initial set within two seconds, and pinned API/CLI/Console facts are unchanged. |
| pf-helper-authorized-idle-deadline-cleanup-and-pinned-facts | The authorized UID connects without sending a packet. Server EOF or the fixed no-fact timeout frame occurs after at least two seconds and before the client's five-second deadline. Client deadline/error, early closure, ancillary data or a facts frame fails. A valid helper read then succeeds, the native descriptor set returns to baseline within two seconds and the original pinned API/CLI/Console facts still match. |

The helper is never restarted between these two checks. After both original pinned
views pass, a fresh independently bracketed native/public PF read anchors the
subsequent outage to its actual latest successful facts; pressure may span a
periodic collection interval. No active denial/deadline assertion is retried. Native ps must identify
the actual owned process handle with real/effective UID/GID 32766 and no direct
children before every descriptor snapshot. Native `fstat -n -p` supplies numeric
slots, including starred socket/pipe slots; text/wd/root/tr are excluded. Strict
bounded parsing rejects wrong PIDs, missing headers, duplicate/out-of-range slots,
unknown names and incomplete output. The initial set requires three consecutive
identical snapshots, 50 ms apart, within two seconds. Restoration waits only for
the same set; equal counts at different slots cannot mask displaced descriptors.
The reviewed fixed native launcher sets RLIMIT_NOFILE to 128. This is finite
functional cleanup qualification, not a sustained flood or resource benchmark.

The new nine-check receipt kind is
`independent-pf-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
Exact version/type/keys, unique fields, ordered mandatory checks, empty diagnostic
stream and actual unprivileged controller refusal are required by qualification.
Historical seven-check receipts retain their original scope and cannot qualify
this candidate. Tool hashes include the actual native fstat and ps used.

Behavioral regressions reject false idle proofs and corrupted descriptor tables,
including equal-count descriptor displacement; Python regressions reject partial,
historical, duplicate, extra-field, boolean-version and diagnostic receipts.
Run `make check lint test secrets go-check go-race go-fuzz`, then freeze clean,
signed source closures for all three repositories and run `make native-read`.
All native component groups, nineteen ordinary checks, nine PF checks, counter
oracle authority refusals, unchanged observation/configuration snapshots, bootstrap
key rejection, owned process/listener cleanup, VM teardown, base-image integrity
and unchanged source inputs must pass. Publish only sanitized candidate evidence.

This does not requalify history mutation or forwarding-fault profiles, measure
RSS/CPU/p95, prove arbitrary orphan discovery, installed-service confinement,
worker interruption/flood behavior, physical appliance support, real browser
accessibility or full M1. Core #43 and Conformance #17 remain open.

The descriptor format follows primary OpenBSD documentation and source; actual
7.9 execution, rather than this reference alone, establishes the native parser:
[fstat(1)](https://man.openbsd.org/fstat.1),
[fstat source](https://github.com/openbsd/src/blob/master/usr.bin/fstat/fstat.c).
