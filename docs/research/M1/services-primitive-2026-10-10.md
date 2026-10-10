# Passive service-process primitive research

Date: 2026-10-10. Status: Scoped native research passed at the candidate below.
This is not a product collector/cache/API/CLI or full M1 acceptance receipt.
Related: [packet](../../milestones/M1/services/README.md),
[ADR 0022](../../adr/0022-base-service-presence.md),
[Test Design](../../milestones/M1/services/TDD.md).
[JSON receipt](services-primitive-2026-10-10.json) contains exact source/native
hashes, profile/patches, boolean outcomes and sanitized failure summaries.

## Decision input and primary sources

The [OpenBSD 7.9 rcctl manual](https://man.openbsd.org/OpenBSD-7.9/rcctl.8)
distinguishes configured enablement from rc.d-script checks. Running a script's
check action is broader authority than passive process inspection. The proposed
product operation never invokes rcctl or evaluates rc configuration/scripts.

The [ps manual](https://man.openbsd.org/OpenBSD-7.9/ps.1) describes accounting
names and stopped/dead process states; it supports the fixed `state=,ucomm=` read.
The [sysctl manual](https://man.openbsd.org/OpenBSD-7.9/sysctl.2) defines process
records and insufficient-buffer behavior. A bounded direct sysctl read supplies
the independent native oracle here, not a new product ABI binding.
[pledge(2)](https://man.openbsd.org/OpenBSD-7.9/pledge.2) describes `ps` inspection
authority. The C oracle succeeded with `stdio ps` and locked unveil; this does
not prove the Go runner or future production Core confinement profile.

Diagnostic source audit: [ps state printing](https://github.com/openbsd/src/blob/cb70e683679a4f2c914d74f8a24ad47e83273e98/bin/ps/print.c)
and [kernel process snapshot construction](https://github.com/openbsd/src/blob/ff2bbb5d9322b561454125d860a684ba748cf1ac/sys/kern/kern_sysctl.c).
These are identified upstream revisions used to diagnose the oracle; they are
not asserted to be the VM's complete matching source tree. Exact guest headers,
kernel and utilities are fingerprinted separately in the receipt.

## Candidate, execution and outcomes

Signed/DCO candidate: `221d68a1c2346ae12c3d3aa6a6a5b0755ad939a1`.
Sources were clean and their captured hashes matched the checkout after the run.
Invocation: `make native-services` (the actual qualification directly invoked
its `python3 tools/native-services.py` runner after the required cross-build).
OpenBSD 7.9 AMD64, patches 001–014 listed in JSON, clang 19.1.7; QEMU 11.1.1 TCG,
four CPUs/4 GiB on ARM64. No host mounts or external egress; loopback SSH only,
ephemeral authentication rotation with public bootstrap-key refusal.

The root fixture orchestrator created four owned synthetic processes before
reading: one ordinary root process, one other-user process, one stopped process
and one unreaped exited process. The unprivileged reader used UID/GID 32767 and
empty supplementary groups. The copied research executable's accounting name
`arxsvcprobe` is outside the proposed product allowlist; the process experiment
starts/stops only these synthetic fixtures. VM preparation rotates SSH credentials,
rewrites the disposable sshd configuration and reloads sshd before the comparison
baseline. No daemon control or configuration mutation occurs in the observed
read-only phase, and the live lab is never involved.

| Native assertion | Outcome |
|---|---|
| Unprivileged KERN_PROC snapshot observes all four across UIDs | Passed |
| Stopped and zombie fixture counts are separately correct | Passed |
| One-record insufficient kernel buffer fails with ENOMEM; partial records are not accepted | Passed |
| Direct reader succeeds under stdio ps and locked unveil | Passed |
| Fixed `/bin/ps -A -o state=,ucomm=` succeeds as the other user | Passed |
| ps counts agree with the independently controlled kernel fixture | Passed |
| A copied executable has the selected accounting name without becoming a real service | Passed |

Comparison checks passed for configuration fingerprints, PF rules, forwarding
sysctl values, route topology and the process accounting-name set. Route activity
counts may change; topology is the comparison oracle. The service comparison
uses ps/sort and never rc.d script execution. This comparison proves neither
functional service health nor packet forwarding continuity. Fixture processes
were killed/reaped, the VM stopped, temporary state removed and the immutable
baseline image hash verified unchanged.

Host `make check lint test secrets go-check` passed, including 70 Python guard
tests and existing Go fmt/vet/tests with CGo enabled/disabled and pure-Go OpenBSD
cross-builds. Three new host tests cover research source-link rejection, failed/
unexpected-output receipt refusal and bounded diagnostic disclosure. Four proposed
synthetic public vectors were checked for internal count/order/null/time consistency;
they are not runtime contract acceptance. Candidate signatures and DCO passed.

## Failed attempts and limits

Candidate `762418e56c754e4bce48c4eb2fb9bb3676895334` failed native compilation:
signal definitions must precede the process header. Candidate
`bc60d8faead550129989c6e38146df32dab1b3d6` then failed fixture readiness. The
diagnostic follow-up `0e1a9385b2bcfbd32c8da59781a55188cfa74fff` located that failure
at assertion line 113: the oracle incorrectly expected SZOMB in the process
snapshot. The passing candidate requires SDEAD plus PS_ZOMBIE for readiness and
uses SDEAD for the dead-process count. Failed completed experiments retained
unchanged comparison baselines and teardown; no failed attempt is counted as
native acceptance. An initial host source-guard test also exposed a temporary
directory ancestor symlink; the guard was corrected to validate the selected
source paths and their ancestors within the source root, with link rejection
regressions. Private failure receipts stay ignored, without native inventories
or arbitrary diagnostics in this public report.

This experiment does not qualify a production native parser, the 12 real daemon
implementations, authenticated executable identity, readiness, configuration intent,
service control, Go confinement, installed startup, cache/API/CLI composition,
sustained churn/maximum population, numeric RSS/CPU/fd/child budgets, forwarding,
Console/browser/accessibility, independent Conformance, hardware or overall M1.
The packet and runtime/consumer tasks remain subject to review and their own
candidate-specific evidence. Process absence is meaningful only after a complete
successful read; name presence cannot establish genuine service health.
