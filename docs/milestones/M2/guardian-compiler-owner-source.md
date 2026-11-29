# Fixed compiler child ownership source

Status: source candidate only; operational admission is constant refusal. No child, account, identity drop, limits, unveil, pledge, exec, signal or native operation was executed to write this source. OpenBSD7.9/amd64 matches the existing guardian source ABI; this is not an8.0 port or qualification. [Fixed compiler framing](fixed-policy-compiler-source.md) and [M2 EDD](EDD.md) retain their authority/acceptance boundaries. PF97 stays deferred.

The historical `native/guardian/compiler.h` API remains one permanently bound private guardian event-loop/process attempt: `begin(completeRequest,count)`, `step()`, immutable `output(count)`, `current()` and once `release()`. The explicit repeated-job API is described below. There is no caller path, command, argument, environment, UID, descriptor, imported PID, owner structure or operation-table/provider plugin. The separate `compiler-admission.c` remains constant-1 before any OS operation. Installed entrypoints and packaging are unchanged.

The owner copies the complete ARXCQ01 request before starting a child, validates the16-byte header, nonempty policy<=256KiB/facts<=64KiB, exact body size and no extra frame. Existing Go policy/facts parsing remains the semantic validator. The single static input/output workspace is less than4MiB (request327696/output3473432+one overflow probe), with the separate bounded attempt metadata below; neither is a native RSS proof. Only the fixed `/usr/local/libexec/arxwall-policy-compiler` is opened/checked and executed with one fixed argv and clean LANG/LC_ALL/TZ/GOMAXPROCS/GOMEMLIMIT environment.

A precommissioned `_arxcmp` user AND group must have nonzero, non-M1 UID/GID, matching canonical public account/group lookups, `/var/empty`, nologin and no listed group members. Account creation, uniqueness and database provenance remain qualification. No M1 socket/group authority is reused. The child clears supplementary groups, permanently sets real/effective/saved group then user identity, and rereads all three identity slots before confinement/exec. It maps its distinct connected endpoint to0/1, `/dev/null` to2 and checks closefrom3. No privileged guardian descriptor survives that source sequence.

A private AF_UNIX stream socketpair is created atomically CLOEXEC/nonblocking. Parent send(MSG_NOSIGNAL) and bounded recv/poll pump both directions incrementally, with a single SHUT_WR after full request to deliver compiler stdin EOF while preserving stdout. There is no listener, network protocol or guardian-wide SIGPIPE change. The child makes its own endpoint blocking before duplicating stdin/stdout. Original fork alone assigns the private PID; successful stdout or supplied metadata never supplies one. Partial/error writes, invalid counts, malformed/oversized output, extra bytes, clock faults and other failures cannot produce DATA.

The compiler must yield one full bounded ARXCB01 frame and EOF. Healthy ownership keeps the original child unreaped until that observation. Only its exact zero exit/reap, followed by every retained descriptor's successful once Close, exposes immutable process-private DATA. Failed/ambiguous wait or Close retains the same unavailable owner; no failed Close/PID reuse/adoption or automatic replacement exists. `current()` corroborates only that same retired private DATA; a consumer may copy it once to its own O_EXCL protected candidate and verify current before/after. No redundant spool or caller-supplied baseline constructor is introduced. `release()` revokes DATA once without resetting the attempt.

The fixed candidate command deadline is10s from the original prebirth monotonic start. Failure begins once-only TERM/KILL cleanup: TERM only after same-call original WNOHANG-running observation, KILL after1s and uncertainty after2s; the fault deadline cannot exceed original start+12s. Unknown wait/signal/clock retains ownership without guessed cleanup. Healthy pumping is nonblocking after begin; there is no source loop sleeping through active guardian stop/watchdog work. Before arming only is the intended integration placement; this module issues no watchdog period or armed authority. Syscall/metadata/account/Close latency and native completion are unqualified, so this is not a hard end-to-end guarantee.

The child candidate limits are CPU5s, DATA512MiB, NOFILE32, NPROC16, CORE0 and FSIZE0; GOMEMLIMIT128MiB is soft runtime guidance. These profile numbers are unqualified source bounds, not measured fit/RSS/scale support. Exec-surviving promises are `stdio rpath prot_exec` (no proc/exec/id/inet/sendfd); preexec adds only exec. Fixed unveils allow compiler execution, loader/usr-lib reads and var/empty, then lock. Retained7.9 kernel source permits __tfork under stdio, but that fact does not qualify complete Go/runtime/library/loader closure. The fixed image inode/path observations do not prove authenticity, prevent pathname upgrades, establish all-writer exclusion, pin loader/library closure or prove no descendants/export. These remain mandatory gates behind false admission; no root-resident Go service is added.

The new focused fixture compiles the actual ownership/child code with every OS/account/process/time/confinement boundary redirected by `compiler-test-ops.h`. Its only real file read is the retained public synthetic `initial-baseline.bin`. `compiler-cases.txt` freezes37 fresh normally exiting modes: valid bidirectional streaming/copy lifetime, gate and request refusals, role/image/FD refusals, read/write/framing errors, unknown original wait/Close, timeout/escalation and the child drop/confinement/exec sequence. Fake fork0 uses setjmp/longjmp, never a true child. A second link with the real default admission runs only the admission case and must touch zero effect callbacks. Focused host syntax and all-intercepted execution results are recorded below; these do not qualify target operations.

DATA is not caller authorization, declared-facts truth, a fresh target, current installed-policy map, native PF correctness, confirmed policy, commissioned account, qualified executable/loader identity or old-producer retirement. Existing installed guardian/commissioning/recovery gates remain closed until their joint acceptance exists. No shared installation/store/package file, issue63, service, credential, PF or self-hosted CI setting is changed by this compiler source slice.

Review correction before execution: an initial0555 `/var/empty` assumption was retracted after the parent verified stock OpenBSD source `etc/mtree/4.4BSD.dist` line545 specifies0755. The source and synthetic fixture require root:wheel0755 for `/var` and `/var/empty`; no OS permission change or earlier executed check is involved.

Host syntax-only validation: the actual compiler owner plus intercepted fixture compile with C11/Wall/Wextra/Werror/pedantic. The first attempt failed because direct cached clang lacked an explicit cached macOS SDK; the second found a test-only sigemptyset macro redefinition, corrected by undefining the existing macro before interception. The third syntax-only attempt passed. All three ordinary compiler processes were reaped/absent with no kill or ledger error; all logs are retained under `.tools/compiler-source-kvz8mt1g`. At that syntax-only checkpoint no fixture binary had run. Subsequent host fixture execution below remains distinct from a native product child. Final independent review/package closure remain parent-owned.

Focused intercepted runtime validation then passed: two host compiler links, all37 fixed positive-admission synthetic modes and the real constant-refusal admission link (one case, zero effect callbacks). The owned outer launcher completed in0.608s, reaped/absent, with no timeout, kill, ledger error or registered children. Its role/FD/process/drop/confinement functions were all intercepted; no actual policy compiler, fork/account/identity/limits/socket/pledge/unveil/exec/signal/native operation ran. Exact case results and both earlier syntax failures remain in `.tools/compiler-source-kvz8mt1g`; full foundation/Go/native/CI checks were not run by this source subtask.

## Repeated-job compiler attempts

Source work under #45/#47 replaces the singleton only for new explicit callers.
The legacy functions stay pinned to one separate historical attempt and retain
their DATA-only release semantics. New `compiler_attempt_*` operations accept only
an exact registered opaque pointer returned by actual private `attempt_begin`.
No pointer-range test, imported PID/FD, provider or caller constructor creates an
attempt. Once reservation occurred, begin returns that same handle even on a
spent setup/birth failure. New jobs must retain it through step, DATA output,
actual owned copy/readback, current corroboration and release. DATA is still not
caller, target, installed-map or native compiler authority.

One shared request/output workspace and at most one original compiler child
remain. Release may yield that workspace after known DATA consumption, or after
fully known failed/NoChild termination and every obtained descriptor's successful
once-close. UNKNOWN keeps workspace/handles and blocks successors. Each tiny
context retains original PID, observed wait/raw status, descriptor numbers and
once-close outcomes permanently for this guardian runtime; no old context is
reset, reused, evicted or made current for a later child. Releasing big buffers
does not release original cleanup history or grant a copier-success Boolean.

The engineering ceiling is4096 new runtime attempts plus one legacy context,
each at most256 bytes, plus one shared workspace; aggregate fixed storage is
less than5MiB. Failed and pre-job attempts consume this ceiling too. It is an
additional runtime admission bound, not merely a filesystem capacity bound or a
new no-expiry job-retention policy. Filesystem history retirement does not
replenish it; exhaustion refuses new attempts. Runtime record retention remains
at least24 hours, with referenced/unknown history protected; that separate store
contract is not implemented by compiler pool recycling. These source arithmetic
bounds are not native RSS, Go fit or admitted appliance capacity.

Before the repeated-attempt body changes, six intercepted expectations were
fixed in `compiler-attempt-cases.txt`: two distinct DATA attempts after known
release with old metadata unchanged; known failed/reaped/closed then a distinct
success; UNKNOWN refuses release and successor without effects; legacy wrappers
never expose a new attempt; foreign pointers refuse before dereference/effects;
and all4096 spent contexts remain registered while capacity exhaustion refuses.
They use the existing complete OS interception and public frame fixture, never
a real compiler child, account, socket or target. Actual results follow only
after execution; all native qualifications and installed gates remain held.

Focused repeated-attempt validation passed: three strict C11 host fixture links,
one host refusal-branch syntax-only check, the unchanged37 legacy cases, all six
new attempt cases, and the real constant-refusal admission case for both legacy
and explicit begin (zero subject-effect callbacks). The attempt fixture includes
the actual source in its translation unit only to compare retained private
metadata; production gains no test export or constructor. Complete subject OS
interception is unchanged. Final results are retained in
`.tools/compiler-attempts-znpnl3bt/results.json`; the preceding pass before the
additional new-entry false-gate assertion remains in
`.tools/compiler-attempts-gh3pphmy/results.json`. Both runs returned normally,
with30-second host compiler and5-second per-fixture bounds. No broad foundation,
Go, native, real child/FD/account/confinement, CI or operational campaign ran.
