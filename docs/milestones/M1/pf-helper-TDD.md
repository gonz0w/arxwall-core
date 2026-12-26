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
