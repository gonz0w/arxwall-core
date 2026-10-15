# ntpd component qualification

Run `make native-ntpd-status` from a clean signed Core candidate. This is an
owned isolated disposable OpenBSD 7.9 AMD64 profile, using the existing pinned
QEMU/base image/Go compiler infrastructure. No live gateway, NAS, compute host,
shared mount, external probe or permanent service/account is involved.

The [reviewed Test Design](../../docs/milestones/M1/service-health/ntpd-TDD.md),
[ADR](../../docs/adr/0024-ntpd-status-read-boundary.md) and
[public contract](../../docs/contracts/service-checks-v1.md) govern the runtime.
This driver qualifies a component, not independent Conformance or complete M1.

## Inputs and fixture boundaries

Before the measured baseline, rotate the public bootstrap key, authenticate the
release source/signature inputs, compile the fixed static reader and a separate
kernel oracle, and stage actual CGo Core/CLI/test binaries. The root-owned reader
path and socket directory are disposable fixture provisions; no rc.d file,
account database, native daemon configuration or production socket mode changes.
Root Go is used only as this disposable supervisor, never as product code.

Production `reader.c` contains no test switch. `reader-fixture.c` is a separately
built image selecting one compiled synthetic control endpoint, with the same
startup/drop/admission/decoder/loop. `fixture.c` supplies fixed fake daemon modes
and product-component unit exercises. Those synthetic tests reuse product code
and are not independent native status oracles. `kernel-oracle.c` is a standalone
read-only KERN_PROC observer adapted from Arxwall Conformance's BSD-3-Clause
oracle; it imports no product decoder. Its observed PIDs never authorize signals.

The actual daemon predicate is compared with the prior independently implemented
release-pinned decoder and fixed ntpctl formatter, with before/after brackets.
No attempt is made to synchronize the clock, enable ntpd, alter peers or initiate
public NTP/DNS/HTTPS traffic. A real unsynchronized report is valid unsatisfied
local evidence. Synthetic synced frames remain explicitly synthetic.

## Groups and test scope

- Keep the existing native Core startup/management/CLI suites and their own
  complete required assertions, plus all ntpd client/cache Go Test/Fuzz seeds
  and the owned fixture descriptor-parser regression. The latter explicitly
  includes OpenBSD fstat socket FD markers and rejects malformed/duplicate rows.
- Before the Go build, an owned child exercises actual startup initialization:
  inherited groups, environment, descriptors, signal state and hard resource
  limits must be reset. The full C suite repeats that case, then exercises
  27 native transport cases, 12 request framing cases and seven
  confinement attempts. Actual descriptor sends are checked independently of
  kernel receive-policy outcomes; every owned child is reaped. No time/PF write
  is executed to force a preferred result. The seven attempts cover root regain,
  pathname read, internet socket creation, fork, exec, hidden Unix reconnect and
  descriptor send; they do not claim every forbidden syscall.
- Actual product reader: corroborate six dropped IDs/groups, exact stdio/unix
  pledge and active/locked unveil with the independent kernel oracle; fixed
  idle five-descriptor census; wrong UID and primary GID, malformed/extra/
  truncated/missing-EOF requests, and a same-process finite rate pair.
- Actual Core/CLI: local predicate agrees, legacy service health/enablement stay
  unknown, 64 pinned reads across eight concurrent readers do not add helper
  descriptors, owned helper STOP/CONT produces client timeout/stale then recovery,
  owned SIGKILL yields stale native-error, retained socket refuses restart, and
  explicit same-inode cleanup/restart recovers the same Core.
- Eight separately owned startup refusals cover preexisting file/symlink,
  writable/wrong-group helper directory, wrong native socket mode/owner and
  wrong fixed image mode/owner. Restore only these declared owned fixture faults
  after their refusal assertions. No real ntpd metadata or config is altered.
  Three actual Core starts with wrong GID, supplementary groups or UID must
  refuse despite valid management credentials.
- Six synthetic daemon faults follow a complete synced report: wrong operation,
  wrong length, duplicate frame, EOF, stall and actually sent right. Require
  native-error with unchanged stale result/timestamps, helper fail-stop, complete
  owned cleanup and no implicit restart. A separately sent caller right must
  also refuse without a native request.

Use exact fixed modes and source hashes. Readiness acquisition before injection
is bounded; do not retry a failed assertion or injected fault inside an attempt.
Only actual exec.Cmd/child handles authorize signals, never census IDs. A failed
reader readiness check terminates and reaps its owned child; assertion diagnostics
contain only a fixed phase and source line, never observed native values. Preserve
failed candidates/attempts separately. The runner rechecks source/native inputs,
five exact selected preservation snapshots plus route topology, bootstrap
refusal, VM teardown and immutable base before a receipt can qualify.

## Evidence and limits

Ignored `.tools/native-ntpd-status-{report,private,snapshots-private,failure}.json`
may contain private native outputs/inventories. Publish only allowlisted boolean/
count/result/hash assertions at the full actual executed signed source revision.
A later documentation head must prove relevant source blobs unchanged; a merge
is not another execution. The receipt validator requires every group, selected
source/header/image, prior suite, preservation row and cleanup outcome.

The fixed descriptor census and finite cached-read cohort do not qualify peak
RSS, CPU, hardware p95, a sustained connect flood or combined M1 budgets. This
VM profile does not exercise dual-stack forwarding peers. Native synchronized/
sensor/median branches, adversarial replacement of a credential-matching native
endpoint, all confinement/syscall variants, installed accounts/startup/reboot
recovery, independent Conformance, Console/browser access and other service
predicates remain separate acceptance. Leave Core #42 and M1 open.

Preparation uses a bounded 15-second SSH connection window, without retries,
with hashed step tracing in ignored private artifacts. After a preparation
failure, a separate bounded authentication-log read may diagnose it; the original
failure is retained and cannot become a passing attempt. Baseline/probe transport
returns to the ordinary launcher policy. The reader's 750 ms, Core's one-second
client and 15-second generation deadlines are unchanged. The local Darwin
ancillary-length compatibility path is not compiled into the OpenBSD product;
its client uses native standard-library control parsing and an actual 64-right
owned-subprocess descriptor-exhaustion regression in addition to ordinary sends.
