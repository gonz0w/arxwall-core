# Active fixed-worker listener failure during forwarding

Status: implemented with scoped [native evidence](../research/M1/active-rule-forwarding-conformance-2026-10-14.md)
at the named candidate; broad acceptance remains open.
One grouped deliverable under Conformance #16 and Core #43; no per-vector child.
Trace: M1-002/003/005/007/008/009; FAIL-01, PRIV-01, LIMIT-01, CONTRACT-01,
NOCHANGE-01, RESTART-01, BUILD-01; Core ADR 0017/0019 and RL-07/08/09.
Related: [active dispatch](M1-active-rule-dispatch.md),
[held admission forwarding](M1-admission-forwarding-failure.md),
[isolated peer fixture](M1-forwarding-peer-fixture.md).

Run `make native-forwarding-active` with clean committed Core/Conformance
siblings. The three owned OpenBSD 7.9 AMD64 guests retain separate management,
two private data links and independent unprivileged source/destination peers.
No host bridge/tap, external data network, mounts or installed service is used.
The gateway builds actual CGo Core/CLI, static native worker/listener/entry and
the existing compile-time fixture 1. The fixture uses the actual supervisor;
its leaf closes output and stalls while holding a read-only PF handle. It does
not run the normal collector or execute a PF ioctl. No runtime dependency,
production behavior, deadline or public management contract changes.

| Stage | Mandatory evidence |
|---|---|
| Ready | Exclusive private bootstrap, actual pledged listener/native worker, complete four-label/eight-scanned API/CLI pages and independent numbered pfctl brackets, native inventory/context parity and credential denials |
| Fault precondition | Both established family streams acknowledged and active; fresh native collection within temporally ordered brackets, healthy listener drained before final retained selection; corroborated idle owned Core pause before fixed worker installation, no HTTP while paused; resume same Core and authenticated refresh |
| Active fault | Exact owned root listener to supervisor to leaf numeric lineage, both worker roles real/effective UID/GID 32765, two matching actual /dev/pf-filtered read-only FD 3 rows, leaf numeric descriptors exactly 0/2/3 and marked journal; same actors/capabilities rechecked immediately before SIGKILL/reap of only the owned listener |
| Resolved outage | Same live reparented supervisor and leaf/capabilities observed once after death; no controller signal to discovered workers; actual supervisor deadline and bounded natural cleanup, independent entry/worker/reserved identity absence; same safe failed journal inode/byte; same-Core native inventory and exact stale/native-error retained API/CLI facts/times/scope/counts and immutable predecessor |
| Fresh outage traffic | 32 new connections per family before recovery, each overlapping both continuing original streams |
| Explicit recovery | Retained endpoint refuses; remove only exact owned dead socket and require marked startup still refuses without socket; corroborated idle Core pause and no survivors; exclusive safe same-inode journal validation/lock, intact rename to fixed dispatch-fault-1.state and distinct empty O_EXCL state; original worker hash restored, explicit listener start and same-Core resume; fresh native/API/CLI recovery bracket and immutable failed selection |
| Finished | 32 recovery connections per family overlap both original streams; 1800 exact echoes per original connection; clean owned Core/listener shutdown, no workers and released endpoints; original failed archive inode/byte and restored worker preserved, independently rehashed after controller exit |

Discovery polls only establish the active precondition within two seconds. The
injected fault is never retried. Immediately after listener death the same
supervisor must be alive under init with its same live leaf. No survivors alone
cannot prove active interruption. Existing three-second collection/two-second
cleanup/six-second backstop behavior is unchanged; the independent cleanup
observation budget is six seconds. Native process and descriptor observations
are finite snapshots, not continuous/exhaustive containment. Unknown ownership
or unresolved actors refuses recovery and relies on owned VM teardown.

The controller reuses the reviewed private archive checks: root:root regular
single-link mode 0600, no-follow open, exact ! byte, exclusive nonblocking flock,
same device/inode before rename and intact archive after recovery/shutdown.
It never truncates that failed inode or adds an automatic product reset.
The idle and held-admission profiles retain their own separate recovery policy.

Schema 8 requires exact scope, all ordered fixed receipt assertions/events,
actual CGo/static fixture identity, complete current independent native Test/Fuzz
seed passes, original worker and failed-marker hashes, all dual-stack traffic,
21 unchanged native snapshot comparisons and main-ruleset PF version continuity.
The fault-executed flag follows a valid completed killed acknowledgement.
Host regressions reject missing/substituted assertions, unexecuted components,
lost archives/images, omitted/ended traffic and preservation failures. Host
foundation, race/eight bounded fuzz and cross-build gates remain separate.

Fixture-mode provenance binds the exact successful native build recipe (including
the fixed linker value), compiled image hash, CGo/static identity and actual
closed-output/stalled-leaf witnesses. In this pinned profile, trimmed native Go
build information omits linker flags and cannot independently attest that value.
Missing or substituted recipe hashes still fail; no worker/fault/traffic/
preservation gate is relaxed.

Native mutation fuzzing and Core test assertions are not executed. Historical
idle/admission, aggregate-PF, service and public Console receipts retain their
original candidate scope. This profile checks public API/CLI; it does not run
Console/browser. Source receipts bind selected Go/C/Python/build/toolchain inputs
to full executed commits. Public evidence contains only allowlisted outcomes,
counts/timings and source/native tool/header/artifact hashes; raw native process,
vnode/PCB values, credentials and private failure diagnostics remain ignored.

Normal collector/PF ioctl interruption, hostile/escaped descendants, exhaustive
confinement, CPU/RSS/p95/flood/fairness/hardware budgets, installed/reboot recovery,
all PF anchors/tables/states, NAT/VPN, browser/functional service health and full
M1 remain open. All native changes stay within the owned disposable topology;
the live lab gateway, NAS and compute systems are untouched.
