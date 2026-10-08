# M1 native binding Test Design

Status: Implementation candidate; native results recorded separately.
Related: [decision](../../adr/0004-openbsd-libc-security-binding.md), [M1 matrix](TDD.md).

| Case | Behavioral requirement | M1 trace |
|---|---|---|
| Input validation | NUL, oversized strings, relative paths and invalid permissions are rejected before libc | PRIV-01 |
| Unsupported build | Every valid operation returns unavailable; no fabricated identity or confinement success | FAIL-01, BUILD-01 |
| Native credentials | Separate root and UID/GID 32767 callers connect; accepted identity matches the kernel fixture; closed connection fails | PRIV-01 |
| Go runtime | After in-process stdio pledge, 64 goroutines allocate, sleep, complete and force GC; permissions cannot widen | LIMIT-01 component |
| Unveil | Allowed file reads; write denied EACCES; hidden file denied ENOENT; locked policy cannot widen | PRIV-01 |
| Unix IPC | Confined listener/client transfer bytes, set deadlines and read peer identity with no inet/exec/proc promises | PRIV-01 component |
| Process-wide denial | File read in another goroutine and Internet socket creation cause kernel SIGABRT after successful confinement | PRIV-01 |
| Exec pointer semantics | Nil preserves a previously selected runtime exec policy; empty policy kills the executed runtime | PRIV-01 |
| Fixture integrity | Clean committed inputs, verified Go archive on host/guest, native compiler/build metadata, binary hashes, VM teardown and unchanged baseline | BUILD-01 component |

Portable tests establish validation and fail-closed behavior only. Irreversible
native tests each run in a fresh, deadline-bound child. An entry-point skip in the
parent suite is expected; the parent invokes and requires each child case. Native
qualification requires the disposable root fixture, rather than skipping credential
tests on a non-root host. Child core files are disabled before deliberate denials.

Run `make native-bindings` from a clean committed tree after preparing pinned tools
and the native image. The launcher downloads the already reviewed OpenBSD Go
archive to ignored `.tools/native-toolchains`, checks its hash again in the guest,
and compiles using base cc in `/home`. Guest module downloads are disabled. Sources
are limited to this package and go.mod; host mounts, .git, credentials and tool
caches are not transferred. Compilation has a 30-minute TCG deadline and native
tests have a 5-minute suite deadline. Cold compilation can be slow under emulation.

The existing isolated launcher rotates SSH authentication, takes its limited
observation snapshots after fixture preparation, and destroys the QEMU snapshot
before publishing the private receipt `.tools/native-bindings-report.json`.
Do not publish raw diagnostics or infer current-errata support from the baseline.
Publish a sanitized receipt and name any failed case explicitly.

Remaining M1 work includes helper UID authorization, protocol/unknown-field and
ancillary-FD rejection, fixed utility policies, descendant cleanup, independent
forwarding/no-change/restart acceptance, management authentication/contracts and
UI acceptance. These binding tests do not satisfy those cases in full.
