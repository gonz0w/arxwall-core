# ADR 0016: PF rule worker pre-runtime startup validation

Status: Proposed implementation component. Date: 2026-10-10.
Related: [Go worker](0015-jailed-go-pf-rule-worker.md),
[Test Design](../milestones/M1/pf-worker-startup-TDD.md).

## Boundary

Add a base-libc C startup component under `native/pfrule`, for a future fixed
supervisor to invoke before any Go runtime. Production constants select
`/var/empty/arxwall-rule` and `/var/run/arxwall-rule/owner.lock`; no caller path,
environment, executable, UID or operation is accepted. These are proposed
packaging paths, not installed files. The native fixture compiles a separate
test variant with literal paths beneath `/home/arxwall-startup`. Both variants
must compile with native warnings treated as errors. No service entry, socket,
installation or privileged management operation is added in this increment.

Only root on OpenBSD 7.9 AMD64 can prepare startup. Walk each ancestor from `/`
with directory-relative [openat](https://man.openbsd.org/OpenBSD-7.9/open.2),
O_DIRECTORY, O_NOFOLLOW and O_CLOEXEC. Every directory must be owned by UID/GID
zero and refuse group/other write and special mode bits; sticky writable test
parents are deliberately outside this profile. The jail itself is mode 0755 or
0555 so the permanently dropped worker can search it. It contains exactly one
regular, single-link, root-owned `/worker`, mode 0555. Refuse symlinks, devices,
FIFOs, hard links, libraries, configuration and additional names. Inspect type
without following links before opening, compare the opened inode and metadata,
and close the executable descriptor after validation.

Bound ELF inspection to 64 MiB, 128 program headers and in-file offsets. Require
ELF64 little-endian AMD64 ET_EXEC, current versions, native header sizes, a load
segment and entry within an executable load segment; refuse interpreter/dynamic
segments, overflow and truncated reads. This is structural static-link validation,
not executable provenance, signing or an allowlist of code. Operator-provisioned
root-owned binaries and ancestors are trusted; a malicious root administrator,
hostile filesystem or concurrent administrative rewrite is outside this boundary.
Packaging must not update or move a jail while its supervisor runs.

## Selected jail and ownership

Keep the validated jail descriptor until entry. Revalidate its contents/worker,
fchdir to that descriptor, [chroot](https://man.openbsd.org/OpenBSD-7.9/chroot.2)
the current directory, chdir `/` and close the directory descriptor. The native
fixture renames the selected jail and supplies an empty replacement at its old
pathname before entry, then executes the actual static Go worker. Selection uses
the held directory rather than resolving the original name again. This does not
claim that chroot protects against root rearranging a running directory hierarchy.
No outside cwd or directory descriptor may reach the worker.

Before jail selection, require a root-owned mode-0700 owner directory and a
pre-existing root-owned, single-link, empty regular `owner.lock` mode 0600.
Never create, truncate, unlink or replace it. Acquire
[flock](https://man.openbsd.org/OpenBSD-7.9/flock.2) exclusive nonblocking ownership
on the validated inode. Keep the regular-file descriptor for supervisor lifetime,
close-on-exec; every forked child closes its inherited reference before exec,
without LOCK_UN (which would release the parent's shared lock). A competing
cooperating startup fails immediately. Lock acquisition/release changes no bytes.
Administrative unlink/replacement defeats inode ownership and is prohibited
while running. The lock coordinates startup; it is not adversarial containment.

Failed preparation closes all acquired handles and yields no startup state.
Failed entry, including partial chroot/cwd transition or close failure, mandates
immediate process exit. Call preparation once with a fresh state; close it only
after all owned workers have been resolved. The caller must establish hard limits,
neutral stdio, fixed PF descriptor 3, permanent IDs, empty groups, exact argv/env,
unveil and pledge as already qualified by ADR 0015. This component does not supply
those steps or the supervisor's strict frame/deadline lifecycle.

## Recovery and follow-up

Process death releases ordinary flock ownership. It does not prove surviving
descendants or kernel operations are gone. No automatic supervisor replacement
after unresolved cleanup is approved; operator recovery and exclusive service
identity remain required. Persistent quarantine/recovery policy, full production
supervision and caller-verified transport need their own implementation and native
qualification before any listener or public rule-counter capability is selected.
The aggregate helper and management contracts remain unchanged.
