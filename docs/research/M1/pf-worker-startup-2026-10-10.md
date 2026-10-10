# M1 PF rule worker startup evidence, 2026-10-10

Status: Pre-runtime validation component qualified; production supervision remains open.
Candidate: `76a645a253b49818fde637ef0790587d39496468`, signed clean execution tree.
Receipt: [sanitized machine-readable evidence](pf-worker-startup-2026-10-10.json).
Design: [ADR 0016](../../adr/0016-rule-worker-startup-validation.md) and
[Test Design](../../milestones/M1/pf-worker-startup-TDD.md).

The base-libc startup component compiled under native warnings-as-errors in both
the production-path and disposable-path variants. Only disposable paths were
executed. Actual static Go/CGo startup and independent PF counter reads passed
after descriptor-selected jail entry, permanent privilege drop and the fixed
resource/capability/environment preparation from the prior worker checkpoint.
The jail used by this component contained only the static `/worker` executable.

| Exercise | Actual result |
|---|---|
| Ancestors and jail | Wrong UID/GID, group-write, special/unsearchable jail modes and ancestor/final symlinks refused |
| Worker and closure | Writable/set-ID/foreign-owner executable, hard link, symlink, FIFO, directory, missing worker and additional jail name refused |
| Native ELF | Real static Go executable accepted; interpreter/dynamic segment, out-of-file program-header offset, wrong machine and invalid entry refused |
| Owner lock | Unsafe directory/file modes, foreign owner, hard link, symlink, missing file, FIFO and nonempty file refused without creating/replacing/truncating a lock |
| Process ownership | Independently opened competing startup refused; child's inherited-reference close left the parent's lock intact; clean parent release allowed later startup |
| Descriptor lifecycle | Every tested refusal returned empty handles and unchanged descriptor count; accepted handles had close-on-exec; non-root preparation refused |
| Selected jail | Original jail renamed and empty replacement placed at its old name; entry used the held directory and actual worker execution succeeded |
| Counter agreement | Canonical private frame held exact three labelled main-rule rows, duplicate/spaced labels and nonzero controlled traffic within independent per-number pfctl before/after bounds |
| Regressions/isolation | All prior binding/helper/read-only/rule/C-worker/Go-worker groups and required snapshot/source/isolation checks passed |

Seven native probe groups passed: 33 top-level Go test/fuzz-seed runners and two
standalone C groups. The signed candidate, selected input closure, static worker,
startup executable/production object, kernel/header and command hashes are in the
receipt. Source inputs matched the signed candidate and stayed unchanged during
execution. Compilation used pinned Go 1.27.1 and base clang 19.1.7 on the recorded
OpenBSD 7.9 AMD64 TCG profile.

Host checks passed: repository/lint/secrets, 57 Python regressions, Go format/vet/
unit/CGo-disabled/cross builds, whole-suite race and all eight bounded fuzz targets.
These host checks do not establish native ABI support. The initial native candidate
failed compilation on uninitialized fixture-header warnings; an intermediate run
was interrupted to correct compile-preflight fail-fast behavior. Both are listed
as excluded in the receipt. Only the completed candidate above is qualified.

Prepared synthetic fixture files were the only mutation targets. Native config,
PF rules, forwarding settings, services and route topology remained unchanged;
route activity counters may change. Bootstrap credentials were refused after
rotation, the VM was torn down and the pinned base image remained unchanged. No
live gateway, NAS or compute resources were accessed. Public evidence contains
whitelisted results/hashes, with no raw diagnostics or native inventory/counters.

## Remaining scope

This is a startup component, not a packaged launcher, supervisor, service or
caller-authenticated transport. Production constants compiled but were not
installed or executed. The root fixture has a test watchdog and bounded output;
production frame/deadline/group cleanup remains separately qualified prototype
behavior until integrated with a reviewed production supervisor.

Root administrators, provisioned executables and filesystem semantics are trusted.
Structural ELF validation does not establish binary provenance. No administrator
may replace the lock inode or alter/move a running jail; descriptor-selected entry
does not make chroot safe against external root rearrangement. Advisory flock
coordinates cooperating startup and releases on process death; it does not prove
descendants or native operations are gone. No automatic restart after unresolved
cleanup is approved; persistent recovery policy and exclusive identity remain open.

The pre-pledge worker's socket/same-UID signalling/group-escape exposure remains.
Caller admission, production supervision/recovery, public cache/API/CLI/Console
rule views, rule history, service health, independent forwarding/performance and
full M1 acceptance remain subsequent work. The recorded VM patch profile does
not establish current errata or appliance hardware performance.
