# Native counter failure and history Test Design

Date: 2026-10-11. Status: Implementation candidate for Conformance #51.
Traceability: M1-002/003/005/008/009; FAIL-01, COUNTER-01, CONTRACT-01,
NOCHANGE-01 and BUILD-01; parent Conformance #15.
Related: [history v1](https://github.com/gonz0w/arxwall-core/blob/main/docs/contracts/history-v1.md),
[history Test Design](https://github.com/gonz0w/arxwall-core/blob/main/docs/milestones/M1/history-TDD.md).

`make native-history` composes the independent ordinary read and aggregate PF
checks with an owned private-jail counter fault profile on OpenBSD 7.9 AMD64.
The root controller changes only its fixed jail wrapper's mode or execute bit.
A fixed root-only C preflight enters the owned jail, removes supplementary groups
and drops to UID/GID 32767, then executes the real `ifconfig -Aa` before native Go
builds. Unprivileged preflight callers and unexpected arguments must be refused
without output. Its required read-only resolver/hosts/services files are copied with their
existing parent directory so base unveil paths remain valid; originals/copies
are fingerprinted and never exported as raw contents. See the
[base ifconfig source](https://github.com/openbsd/src/blob/master/sbin/ifconfig/ifconfig.c)
for the unveil path requirements; qualification uses the actual pinned guest
executable, not that moving source as an oracle.
Core, CLI, Console and getifaddrs oracle run as UID/GID 32767 without groups.
The actual Core is built with native CGo; selected Console/checkers/components
are checksum-verified pure-Go cross-builds executed on the actual target.
There are no product imports, injection options or runtime dependencies.

The static C wrapper accepts only fixed counter/table-zero route arguments.
Native mode execs a copied base netstat. Timeout pauses until Core's deadline
terminates its owned command group. Partial mode first emits actual native
netstat output, waits for that child, then emits an invalid row with exit zero.
The collector must reject the entire attempt. Execute denial affects only the
jail wrapper, including its route reads; successful interface facts must remain
available in the partial generation. No native interface, clock, guest executable
or live lab configuration is changed. Wrapper faults are test-only seams, not
claims of a naturally occurring kernel-format failure.

| Required native check | Independent expected result |
|---|---|
| initial denial | Missing raw counter page is empty with null fact metadata; lo0 observed through real interfaces has an explicit counter-unavailable point with null totals/delta, never zero; an unobserved name remains 404 |
| native baseline and continuous pair | Fresh successful raw counters match before/after getifaddrs exact-integer brackets and collection intervals; history totals equal selected lo0 source; baseline has no slope; next pair has exact public-source arithmetic |
| timeout | Actual three-second collector deadline; retained exact raw rows/fact times, separate failed attempt; failed point has null totals/delta |
| partial malformed output | Native prefix plus malformed suffix rejects all new facts; retained inventory is not relabelled as a new sample |
| later denial | Permission-denied stale inventory, available interfaces and explicit history gap |
| recovery | Same Core recovers native kernel-bracketed facts; first new point is baseline, next eligible point continuous; no slope across failure |
| owned shutdown | Console/Core terminate and reap; both listeners can be rebound; fixture mode/permissions/credential absence and every copied image/library plus original host netstat are verified |

Every selected fault, baseline and recovery history must agree with the actual
CLI and compiled Console full/HTMX fragment, including all table cells, source
links and SVG lines. Exact selected counter pages also agree with CLI. Prior
selected windows stay immutable after failure and recovery; no fallback is used.
Independent component mutations reject zero substitution, missing nulls,
retimed retained facts, partial replacements and wrong generation/status/interval.

Qualification requires a clean signed source closure, every named component,
ordinary, PF and history check, authority refusals, jail restoration, unchanged
configuration/PF/routes/forwarding/service-name snapshots, bootstrap refusal,
VM teardown, immutable base and unchanged source. Public receipts contain only
fixed checks, counts and hashes; no raw counters, inventories or credentials.
Failed attempts remain candidate-bound. Core startup suites are compiled only.

Native resets/recreation/identity changes, timing/clock induction, hardware
throughput, browser-engine/accessibility, sustained resources, service/rule and
forwarding-fault requalification and full M1 acceptance remain separate. The
kernel bracket is independent of netstat, not an external wire meter or atomic
snapshot. Synthetic reset/zero/high-volume vectors retain their existing scope.

## Command interruption and sustained reads

[Core #43](https://github.com/gonz0w/arxwall-core/issues/43) extends FAIL-01
and LIMIT-01 in the existing disposable history run. The original timeout
case stays in place. During the concurrent timeout case the jail command
forks one child. Both wait in the owned command group. A private process
census must show the Core → netstat → netstat chain under the unprivileged
account before the burst. The controller never signals a PID from this census.
After the production deadline, require the exact timeout gap, retained facts,
a childless Core and absence of both witnessed processes and their children
within 15 seconds of observation. A 30-second fixture alarm bounds a broken
run. Recovery still requires a new baseline and a continuous native interval.

After clock restoration, allow ten seconds for refresh tokens to refill.
Run 30 consecutive two-second rounds against the real counter command.
Each pins one page and admits a refresh while two readers each check the
same selection four times at half-second intervals. Drain both readers
on every path. Require progress after each round and match cumulative
generation advances to the jail command ledger at every idle boundary.
Count periodic collections too. Require the same instance, ready counters,
60–90 seconds of work and a final childless Core. The suite deadline remains
nine minutes. Reject earlier receipts without the sustained group.

This tests a command deadline and a bounded minute of authenticated traffic.
It leaves interruption within a kernel PF ioctl, continuous wrong-peer load,
arbitrary descendants and hardware soak outside the claim.
