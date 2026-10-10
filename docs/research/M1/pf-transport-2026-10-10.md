# M1 connected rule transport evidence, 2026-10-10

Status: Connected one-shot component qualified; listener/service remain open.
Candidate: `7da026915b48dc03908bdaf63fe0ebcfe3b84a68`, SSH-signed clean execution tree.
Receipt: [sanitized machine-readable evidence](pf-transport-2026-10-10.json).
Design: [ADR 0018](../../adr/0018-connected-pf-rule-transport.md) and
[Test Design](../../milestones/M1/pf-transport-TDD.md).

The fixed C connected entry authenticated a disposable UID/GID 65534 caller
before receiving its request or opening PF. The connected Go client authenticated
the root-bound server before sending the fixed request and write-half EOF. Actual
labelled counters traversed the shared validated C startup and static dual-role
Go/CGo supervisor, matched independent numbered PF reads before/after, and
included duplicate/spaced labels and nonzero controlled traffic. Independent
process inventory found no surviving dedicated UID 32765 workers after completion.
Only separately compiled literal disposable startup paths executed. The production
variant compiled with native warnings treated as errors; no listener was installed.

| Exercise | Actual result |
| --- | --- |
| Admission without PF | Fixture linked without PF/startup symbols admitted exact and byte-fragmented requests; wrong UID, root UID, wrong GID, missing/regular/listening/seqpacket FD profiles refused |
| Request grammar | Empty, unknown version/operation, duplicate field, trailing newline and oversized requests refused without facts |
| Request deadline | Exact bytes without write-half EOF reached fixed timeout outcome 72; no PF operation or facts |
| Request capabilities | One and 128 supplied rights refused; dedicated entry exited immediately, closing any installed descriptors |
| Actual connected read | Root server and permitted non-root client agreed on three native rows within independent PF counter bounds after resolved supervisor cleanup |
| Response framing | Fragmented empty canonical and >128 KiB/512-row frames with exact maximum uint64 counters matched; malformed, empty and oversized replies acquired no facts |
| Response EOF | Complete valid JSON without response EOF timed out without facts; portable trailing data was refused |
| Response capabilities | One and 64 supplied rights rejected using header-only control space; descriptor count unchanged after warm-up plus 16 repeated reads per boundary |
| Caller/server authority | Root client and seqpacket client refused; a server actually bound under UID/GID 32764 received no request bytes from the permitted client over 17 attempts |
| Cancellation/profile | Portable pre-canceled context and wrong authority sent no bytes; cancellation during a partial open reply acquired no facts; unsupported host public entry closed its connection without a request |

All nine required native groups passed: prior binding/helper/read-only/rule/C-worker/
Go-worker/startup/supervision groups plus connected transport. Exact named tests
and fixed assertions were present; source input closure matched the signed
candidate and remained unchanged through teardown. Binary/header, command and
source hashes appear in the sanitized receipt. No raw counters or diagnostics are
published. Go 1.27.1 and base clang 19.1.7 ran on the recorded OpenBSD 7.9 AMD64
TCG profile. Functional VM evidence does not establish hardware performance.

Host repository/lint/secrets gates, 61 Python regressions, Go format/vet/unit,
CGo-disabled/cross builds, whole-suite race and all eight bounded parser/contract
fuzz targets passed. The final completion-deadline hardening and partial-reply cancellation regression
additionally passed the package race suite. The admission clock is checked again
after write-half EOF before startup. Request/response source inputs and qualified worker behavior
were unchanged during native execution.

Native configuration, PF rules, forwarding, services and route topology remained
unchanged after fixture preparation; activity counters may advance. Credentials
were rotated/refused, the VM was torn down and its pinned base image stayed
unchanged. No live gateway, NAS or compute resource was accessed.

## Remaining scope

This is one connected read supplied by a trusted external root dispatcher.
Production listener namespace/account provisioning, queue bounds, serialized
dispatch, installed service, fatal-watchdog quarantine/recovery and Core/cache/
API/CLI/Console rule integration remain open. Empty EOF is a transport failure,
not zero counters; canonical empty facts require a complete successful response.

Root/filesystem and an immutable running jail/owner lock remain trusted. The
broader pre-pledge collector can create sockets, signal its same-UID supervisor
or escape its process group. Chroot/unveil and experimental per-UID NPROC 32 do
not qualify hostile containment, memory/CPU guarantees or escaped descendants.
Admission uses an interruptible poll deadline; kernel hangs and scheduler failure
are unqualified. Supervisor process death may release flock while survivors
remain: automatic replacement after unresolved cleanup is not implemented.
Nested anchors, stable reload identities, atomic rule counters/history, current
errata release qualification, independent forwarding continuity, hardware budgets
and complete M1 acceptance remain subsequent work. Aggregate-helper promises
and public management contracts are unchanged.
