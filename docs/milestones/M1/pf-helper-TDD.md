# M1 PF read-helper Test Design

Status: Implementation candidate; native evidence recorded separately.
Related: [ADR 0005](../../adr/0005-pf-read-helper.md), [M1 matrix](TDD.md).

| Exercise | Required result | Trace |
|---|---|---|
| Invalid protocol | Unknown op/field, duplicates, alternate types/version, invalid UTF-8, oversize and trailing JSON never read PF | PRIV-01, PARSE-01 |
| Wrong UID / failed credentials | Deny before receiving request/native read; no PF facts | PRIV-01 |
| Passed descriptor | Close received duplicate, reject request, preserve sender descriptor; no native read | PRIV-01, LIMIT-01 |
| Native error | Permission/unavailable/other errors remain distinct, with no fabricated disabled/zero facts | FAIL-01 |
| Idle / stuck native read or descriptor cleanup | Accepted session closes within deadline; either stalled native phase kills dedicated helper rather than leaking a worker | LIMIT-01 |
| Descriptor close failure | Attempt cleanup of remaining rights, then fail the helper; no continuing with an uncertain leaked descriptor | PRIV-01, LIMIT-01 |
| Portable startup | Unsupported build creates no socket/native privilege change | FAIL-01, BUILD-01 |
| Actual native transport | Configured UID uses seqpacket; root with path access is denied; real status matches independent base-tool fixture | PRIV-01, NATIVE-01 component |
| Native rejection recovery | Unknown/duplicate/oversized/FD requests rejected; valid query remains successful after repeated 64-FD messages and idle timeout | PRIV-01, LIMIT-01 component |
| Permanent privilege drop | All real/effective/saved IDs set, supplementary groups absent, different Go threads observe drop, root regain denied | PRIV-01 |
| Descriptor confinement | Launcher closes inherited test FD; read-only PF FD still works after drop/unveil/pledge; device reopen fails; closed/zero reader fails | PRIV-01 |
| Kernel read-only gate | Disposable C probe attempts DIOCSTOP through O_RDONLY, requires EACCES and unchanged enabled status | PRIV-01, NOCHANGE-01 component |
| Fixture integrity | Verified inputs, limited snapshots unchanged, guest teardown and unchanged baseline | BUILD-01, NOCHANGE-01 component |

Portable recvmsg component tests use stream sockets and explicit fixture identities;
they establish admission/closing/error handling, not OpenBSD credentials or
seqpacket behavior. Native tests require root and the actual configured UID/GID
32767 and worker 32766. Subprocess entry-point skips are invoked and required by
their parent tests. The baseline has PF enabled and live SSH state activity.
Compare a helper sample against stable before/after independent pfctl readings,
with at most five retries for legitimate state churn. Populated rule/counter and
controlled dual-stack gateway profiles remain acceptance work.

Run foundation/unit/race gates and `make go-fuzz` for bounded protocol fuzzing.
Run `make native-helper` from a clean committed candidate. It reuses the pinned
isolated VM/toolchain bootstrap, compiles with base cc, and runs binding and helper
tests plus the separate read-only descriptor probe. No live gateway or persistent
service is used. Raw diagnostics stay ignored; publish sanitized receipts.

Full forwarding/no-change/restart acceptance, flood/hardware performance, PF
labels, ordinary inventory collectors, authenticated management contracts, CLI,
Console and independent Conformance remain outside this component checkpoint.

## Standalone receipt requirements

For [#43](https://github.com/gonz0w/arxwall-core/issues/43) and
[#145](https://github.com/gonz0w/arxwall-core/issues/145), require the named
binding and helper test passes, including separate read and ancillary watchdog
cases. Each required result must appear once. Require the exact four positive
assertions from the fixed read-only descriptor probe, unchanged source hashes,
clean source state, rejected bootstrap key, preserved observations, guest
teardown and immutable base verification. A successful exit alone is insufficient.

The watchdog cases block fixture callbacks in userspace. The descriptor probe
observes completed kernel operations. Neither witnesses interruption of an
in-flight PF ioctl. Such a claim requires evidence tying the owned process,
operation entry, interruption and outcome to the same native call.

### LIMIT-01 status interruption observation

Run `make native-pf-interruption` on a clean candidate. This adds a separate
single-threaded O_RDONLY reader to the native-helper snapshot. A 10 ms real
timer delivers SIGALRM without SA_RESTART during 1,024 DIOCGETSTATUS attempts.
Two successful enabled controls bracket the sample. Guest ktrace records only
system calls of the fixture. Require paired kdump entries and returns on the
same PID, descriptor and request, with the same nonzero EINTR count reported
by the reader. Discard raw traces with the guest. Keep aggregate counts in
the private receipt. No interruption or incomplete evidence fails this target.

The OpenBSD 7.9 release sys/net/pf_ioctl.c status path uses rw_enter_write
and pf_status_read without an explicit interruptible wait. A timer does not
guarantee cancellation. Even an EINTR establishes a syscall outcome only.
It cannot locate a wait inside the driver or prove production watchdog
cleanup during that wait. Keep those limits separate from confinement.

### OpenBSD 7.9 signal control

For the [release source](https://cdn.openbsd.org/pub/OpenBSD/7.9/sys.tar.gz)
(SHA-256 `c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1`),
a caught signal has no supported path to abort a normal
[DIOCGETSTATUS](https://man.openbsd.org/OpenBSD-7.9/pf.4#DIOCGETSTATUS)
read with EINTR. This conclusion concerns the PF operation on a valid
descriptor with valid memory. It does not bound time spent waiting for locks.

* Under sys/kern, sys_generic.c:415 dispatches through fo_ioctl.
  vfs_vnops.c:513 and spec_vnops.c:353 route character-device requests
  to the driver. Copy and permission failures are separate outcomes.
* net/pf_ioctl.c:1987 starts with zero error, takes pfioctl_rw at 2102
  and calls the void pf_status_read at 2914. It unlocks at 3994.
  The RW_INTR sites for state-list operations do not serve this request.
* net/pf.c:9140 snapshots counters under NET_LOCK, PF_LOCK and the
  fragment mutex. See sys/systm.h:342 and net/pfvar_priv.h:628,671
  relative to the sys source directory. Both write locks and pfioctl_rw
  use rw_enter_write. kern/kern_rwlock.c:99 passes zero flags. Lines
  289–311 require RW_INTR for PCATCH and propagation of a sleep error.
* The disposable profile through 014_expat has no relevant change in the
  [7.9 errata](https://www.openbsd.org/errata79.html). Recheck this analysis
  for different kernels. Record /bsd digest and patch inventory per run.

Run `make native-pf-signal-control` to test this expectation separately.
Both trace modes require the same process and handler to interrupt a
blocking one-byte read on its own empty pipe after the PF sample. Check
the pipe descriptor and kernel EINTR independently of all PF pairs.
Only alarms counted before the pipe phase count toward the PF sample.
The signal control requires at least one such alarm and all timed PF reads
to succeed. It fails if any PF read returns EINTR. The interruption target
still requires actual PF EINTR. Neither result establishes signal timing
inside the driver, cancellation of a wedged kernel thread or a deadline
for reaping one. Keep watchdog and process cleanup evidence separate.

## Proposed OpenBSD 7.9 qualification for a stalled status read

**Decision requested from Cam for [#43](https://github.com/gonz0w/arxwall-core/issues/43)
and [#145](https://github.com/gonz0w/arxwall-core/issues/145).** Qualify the
deadline for accepting a result and the handling of an unresolved helper
separately from the ability to interrupt a kernel operation. This proposal
covers only the aggregate `DIOCGETSTATUS` reader on OpenBSD 7.9 amd64. It
changes no current gate, code, privilege, wire format or operator procedure.
Both issues remain open pending review and execution.

The [signal analysis](#openbsd-79-signal-control) explains why a caught
signal cannot reliably produce the outcome required by the
[strict interruption test](#limit-01-status-interruption-observation).
For this profile, propose requiring the signal control **and** every
application-level observation below for LIMIT-01, FAIL-01, PRIV-01 and
NOCHANGE-01. Retain the strict test and its actual outcome in the record.
A claim of interrupted PF I/O still requires that test to pass. If the
product requires bounded kernel cancellation or a fixed time to reap a
blocked process, this proposal cannot satisfy it. Keep that requirement
open until the platform supports it and independent evidence exists.

### What the operator can rely on

Core must reject a late answer even when it contains valid facts. The
[client](../../../internal/pfhelper/client.go) has the earlier of its parent
deadline and three seconds from request start. The
[helper](../../../internal/pfhelper/server.go) has its own three seconds
from acceptance, including admission. Neither clock restarts at native
entry. The watchdog requests process exit on expiry. A kernel wait can
delay exit. Until the operator can verify termination, the existing helper
still owns its slot. Do not start a replacement, unlink its socket or
grant new authority. Keep the [existing operator-owned lifecycle](../../adr/0005-pf-read-helper.md)
and allow unrelated cached reads to continue.

### Required evidence for a future candidate

Use fresh disposable guests and the existing standalone checks above.
Record the signed revision, source and executable hashes, release, patch
list, kernel digest, monotonic clock source, limits and independent
observer before running. Recheck the lock path against the actual kernel
sources. A changed path or unknown patch invalidates this profile selection.
Record each result separately. A missing observation blocks acceptance.

Proposed fixture limits for review are a one-second short parent budget,
a 25-second ownership hold spanning two ten-second scheduler intervals
and a 60-second outer stop per case. Start the hold just before a witnessed
collection. Allow at most one second after the applicable deadline for the
observer to see the client return or a userspace watchdog exit. This
observation allowance never extends the deadline for accepting facts.
Fail the case if the observer misses the bound. Report kernel wait duration
as unknown unless independently witnessed.

1. **Kernel behavior.** Require the exact signal-control target, both
   successful controls, all 1,024 timed reads, at least one alarm during
   the sample, paired trace and reader counts, and the separate pipe
   interruption. An unexpected PF interruption requires fresh analysis.
   Preserve all existing descriptor, identity and confinement checks.
2. **Deadline and data.** In a test-only fixture, first obtain a good
   generation. Hold the helper response across the real client deadline.
   Separately test a shorter parent deadline and a valid response delayed
   past expiry before decoding completes. Record start, expiry, release
   and client completion for each attempt. Require no successful late
   result, retry or new PF facts. Verify timeout on deadline expiry and
   transport failure on earlier helper loss (reported as
   `native-error` by the [PF collector](../../../internal/observation/pf.go)). Compare the selected API and
   CLI observations with the previous generation. Preserve the exact old
   values and fact times as stale. Repeat without a previous success and
   require missing facts. Never synthesize disabled PF or a zero count.
3. **Ownership while unresolved.** Use a separate controlled fixture
   that withholds proof of exit from the lifecycle owner. Keep the original
   process identity and socket under observation. During the hold, attempt
   refreshes and pinned reads from two authenticated clients across two
   collection intervals. Require immutable pinned facts, continued access
   to unrelated sections, at most one active helper read, no replacement
   or socket removal and no growing population of waiting workers or open
   descriptors. Record admission decisions and process and descriptor
   counts before, during and after the hold. Fail if ownership cannot be
   established. This fixture models uncertainty about exit only.
4. **Exit and recovery.** In separate read and ancillary callback stalls,
   require the existing watchdog cases and independently witness exit 70,
   the owner's wait result and return to the descriptor baseline. Verify
   the original process and owned descendants are gone before operator
   cleanup. Only then exercise normal startup and require a new successful
   sample consistent with independent PF observations. Compare rules,
   forwarding and configuration with the baseline and verify teardown
   and the immutable parent digest. If cleanup is unresolved, stop the
   campaign and retain a failure receipt. VM disposal alone proves no
   application cleanup.

A reviewer must agree on the fixture boundaries and numeric observation
limits before implementation. Keep scheduler delay and actual elapsed time
in the receipt. A late return with discarded data can meet the freshness
check while failing a response-time limit. Neither a simulated stall nor a
pipe interruption demonstrates time spent inside the driver. Flood capacity,
hardware latency, rule enumeration and other releases require their own
evidence. Adoption requires explicit review of this scope and any related
changes to [ADR 0005](../../adr/0005-pf-read-helper.md) or the [M1 matrix](TDD.md).

## OpenBSD 8.0 aggregate status

Cam selected this target on 2026-12-31 for
[#43](https://github.com/gonz0w/arxwall-core/issues/43). The diagnostic
below covers the release kernel only. At the diagnostic revision the client, helper
and inventory rejected 8.0. The migration admits this exact release for
aggregate status and unprivileged inventory only.

### Release evidence

The [8.0 kernel source](https://cdn.openbsd.org/pub/OpenBSD/8.0/sys.tar.gz)
matched the manifest verified with the [release key](https://www.openbsd.org/80.html).
The archive SHA-256 was
`964b1aed7839b86f4e010a0fdd03dcd409e6f569e69fe85f95e5fceb740c2aaf`.
Paths below start under sys.

* net/pfvar.h:1660 defines DIOCGETSTATUS as a read/write request. Use
  the native header and zero the structure before the request.
* net/pf_ioctl.c:2062,2911–2912,4018 takes the write lock, propagates
  the result from pf_status_read and releases the lock. In net/pf.c:9174–9192
  an unterminated interface name can return ENAMETOOLONG. A valid request
  still takes the network and PF write locks and the fragment mutex.
* sys/systm.h:340 and net/pfvar_priv.h:628–629,671 select those locks.
  kern/kern_rwlock.c:99–102,289–311 passes zero flags for write entry and
  requires RW_INTR to propagate an interrupted sleep. This path provides
  no supported signal cancellation for an ordinary valid status read.

On [cec5abd](https://github.com/gonz0w/arxwall-core/commit/cec5abda9312e55716de8c1fec25b3645b16a83e)
the disconnected amd64 guest had no syspatches. Its kernel SHA-256 was
`594057c2f4fe622bf732ce013c4cc4dc73d3aafe25c7e378dc307663501038cb`.
The installed PF header matched the release source. Both enabled controls
and 1,024 timed reads succeeded. The reader and paired syscall observations
agreed on zero PF interruptions with 36 alarms. The pipe returned EINTR.
PF stayed enabled and the rules digest was unchanged. This standalone
diagnostic exercised neither the helper nor its lifecycle.

### Acceptance boundary

On 2026-12-31 Cam adopted the alternative criteria for 8.0 because
ordinary status reads lack a supported cancellation path. Require all four groups and numeric
limits in the [fixture design](#required-evidence-for-a-future-candidate)
on the exact 8.0 candidate for LIMIT-01, FAIL-01, PRIV-01 and NOCHANGE-01.
Verify the kernel, headers, patch set and lock path again before applying
the profile. Preserve all standalone, independent no-change and recovery
checks. Record strict interruption separately. Zero PF EINTR cannot pass
that test. Never credit the observer allowance toward the result deadline.
Any missing observation or unresolved cleanup blocks acceptance.
