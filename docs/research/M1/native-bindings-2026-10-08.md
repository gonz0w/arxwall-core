# M1 native libc binding evidence, 2026-10-08

Status: Native component tests passed; full M1 remains in progress.
Candidate: `4b6283e76d3d725d77b016114933adcc85e23cac`, clean execution tree.
Receipt: [sanitized machine-readable evidence](native-bindings-2026-10-08.json).
Design: [ADR 0004](../../adr/0004-openbsd-libc-security-binding.md) and
[binding Test Design](../../milestones/M1/native-bindings-TDD.md).

## Result

The first-party CGo binding compiled natively with Go 1.27.1 and OpenBSD base
clang 19.1.7 on the pinned disposable OpenBSD 7.9 AMD64 fixture. No external
Go module or package was installed. The reviewed Go archive hash was verified
on both host and guest. The compiler ran inside the isolated guest with module
downloads disabled; there were no host mounts.

| Exercise | Actual result |
|---|---|
| Accepted Unix caller | Kernel identity matched root UID/GID 0 and a separate caller UID/GID 32767 |
| Closed connection | Credential read failed and returned no usable identity |
| In-process `pledge("stdio", NULL)` | 64 goroutines allocated, slept, completed and forced GC; attempted widening returned EPERM |
| Locked unveil | `/etc/hosts` read succeeded; write denied EACCES; hidden `/etc/passwd` read denied ENOENT; widening denied EPERM |
| Confined Unix IPC | Socket listener/client, deadlines, bytes and peer identity succeeded without inet/exec/proc promises |
| Revoked file access | Read in another goroutine caused kernel SIGABRT after successful pledge |
| Revoked Internet access | TCP socket creation caused kernel SIGABRT after successful pledge |
| Empty exec policy | Executed Go runtime was terminated with SIGABRT |
| Nil exec policy | Previously selected `stdio rpath proc` exec policy remained; executed research runtime completed |
| Invalid input | Embedded NULs, oversized promise strings, relative paths and invalid unveil permissions were rejected |

Each irreversible case ran in a fresh child process with a deadline. Core dumps
were disabled before deliberate violations. The two parent-suite skips in the
receipt are subprocess entry points, which the parent tests invoke and require;
no credential or confinement acceptance case was skipped.

Portable foundation, Go vet/unit/race, secret, source-transfer integrity and
cross-build checks also passed. Their portable binding tests establish explicit
unavailability, not native confinement. OpenBSD's CGo tests were native functional
tests; this receipt does not claim OpenBSD race-detector coverage.

## Difference from the launcher research

The [earlier research](native-observation-2026-10-08.md) applied pledge before
executing Go. Its stdio-only startup failed. This candidate calls the binding
after Go has initialized and tests the resulting process. The exercised runtime
workload succeeds under stdio alone. That supports narrowing a dedicated process
after initialization; it does not qualify every future Go or helper code path.

The tested native executable SHA-256 is
`b8110cae058d9e0b8020b65b58844309e6ec78983b5f826d4ffbacefa808b407`.
The receipt retains source hashes, native toolchain/compiler data, binary hashes
and build metadata with CGo enabled. Builds use `-trimpath -buildvcs=false`;
candidate identity comes from the explicit receipt, not incidental embedded Git
metadata. This is identified build evidence, not independently reproduced release
output or a release-hardening audit.

## Fixture integrity and remaining work

SSH bootstrap authentication was replaced with an ephemeral key and public-key-only
policy before observation snapshots; the public bootstrap credential was rejected.
The limited six-file configuration hashes, PF rules, forwarding flags and started
service inventory were unchanged. Raw route activity counters changed; comparison
excluding only Ref/Use found unchanged topology. The QEMU snapshot was destroyed
and the pinned baseline image hash remained unchanged.

This is TCG on a macOS ARM64 host, with four virtual CPUs and 4096 MiB memory.
The receipt retains the baseline's 14-patch inventory. No claim of current-errata
qualification, appliance performance, forwarding continuity or full NOCHANGE-01
is made.

Next: select and test the complete bounded read-helper policy. It still needs
configured service-UID authorization, private socket ownership, strict operation
and field validation, ancillary-FD rejection, fixed native reads, deadlines,
descendant cleanup and independent failure/no-change evidence. Management
authentication/contracts, collectors, Console and full M1 acceptance remain open.
