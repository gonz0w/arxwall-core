# OpenBSD libc security binding

Status: Proposed; implementation candidate. Date: 2026-10-08.
Scope: M1 caller identity and process confinement primitives.

## Decision

Use a small first-party CGo binding to OpenBSD base libc for `getpeereid`,
`pledge` and `unveil`. It lives in `internal/platform/openbsd`, with no external
Go module or vendored native library. Unsupported OS builds and OpenBSD builds
without CGo return an explicit unavailable error. A future helper must refuse
startup if any required primitive is unavailable or fails.

Do not emulate caller identity from messages, socket filenames or portable
development fixtures. Read effective UID/GID from the live Unix connection inside
`RawConn.Control`, which protects the descriptor from concurrent close/reuse.
The returned GID is the connection's effective GID, not supplementary groups.
Helper authorization will require an explicitly configured service UID; broader
group membership policy needs its own design.

C wrappers capture errno before returning across the CGo boundary. Inputs reject
embedded NULs and excessive strings before conversion; unveil accepts only fixed
absolute paths and valid permission characters. Preserve the distinction between
a nil exec-promises pointer and an empty string. No wrapper invokes a shell,
executes a command or changes firewall/network configuration.

Confinement is irreversible and process-wide. The API is internal, and only a
dedicated process may select and apply its fixed policy after initialization.
Strings here are programming inputs, never a management API or caller-selected
helper operation. Existing descriptors remain accessible after unveil; the helper
must close unwanted inherited descriptors before installing its policy.

## Dependency and maintenance review

Inputs are the pinned Go 1.27.1 OpenBSD AMD64 archive, base libc and base C compiler
in the checksum-pinned OpenBSD 7.9 fixture. The implementation is BSD-3-Clause
first-party code; it adds no independently updated runtime library or package.
Go/CGo and libc ABI changes require native retesting. Product release qualification
still needs current errata, dependency/advisory review and the full M1 matrix.

CGo adds native build/linking requirements and a small amount of `unsafe` solely
to free C-owned strings. It also makes the C runtime part of the process's security
surface. Keep these wrappers small, verify UID/GID widths at compilation and avoid
retaining Go pointers in C. The current tests do not establish appliance resource
budgets, compiler hardening completeness or release reproducibility.

Alternatives: a new external syscall module would add a separate dependency and
update boundary. Hand-written raw syscall/assembly bindings would add ABI-sensitive
code; OpenBSD's Go syscall path uses libc trampolines, so numeric syscall guesses
are inappropriate. A C launcher alone cannot validate an in-process Go policy
after Go initialization. A C-only helper remains an option if later bounded native
reads cannot be confined adequately in Go; this ADR does not choose that helper.

## Validation and limits

Follow the [binding Test Design](../milestones/M1/native-bindings-TDD.md). Native
component evidence qualifies only exercised code paths, never the full read helper,
management service or M1. No automatic service installation is introduced.
Tests deliberately abort isolated child processes, never the live gateway.

Primary references: [getpeereid(3)](https://man.openbsd.org/getpeereid.3),
[pledge(2)](https://man.openbsd.org/OpenBSD-7.9/pledge.2) and
[unveil(2)](https://man.openbsd.org/OpenBSD-7.9/unveil.2). The native fixture's
actual headers/libc and test results determine the supported binding candidate.
