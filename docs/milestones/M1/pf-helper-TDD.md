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
