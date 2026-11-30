# Guardian watchdog ownership: first production source slice

Status: source implementation in progress; installed guardian and boot entry
remain refusal-only. Tracks Core #45. No native qualification or writable mode.

The maintainer approved the appliance-watchdog/recovery-first-boot direction for
source implementation on 2026-10-22 (conversation
`Sentinel_56996e06d9e88191b201f6dd31fa8856`). This changes the 120-second bound
to **confirmation admission**, not durable completion. Timely admission may settle
after the deadline without competing rollback. Success still requires qualified
durability, installed-policy agreement and authoritative job identity. A lost
reply/reset may resolve to the candidate only through qualified recovery.

This initial slice owns the production C watchdog boundary and its admission/feeding
rules. The later [same-owner activation/terminal source](initial-pf-install-source.md)
adds actual PF composition, recovery settlement and known terminal release while
retaining all installed/native gates. The OpenBSD adapter uses only fixed watchdog sysctls. The guardian and boot
executables refuse before touching that adapter: no positive native qualification
factory exists. The initial checkpoint alone supplied no PF/journal/verifier/boot composition;
the integrated source still supplies no qualified installed/capture authority.

## Frozen failure expectations (before implementation)

| ID | Stimulus | Required behavior |
|---|---|---|
| W01 | Installed guardian or boot entry, qualification absent | Refuse; zero watchdog/clock callbacks |
| W02 | Invalid profile or non-new ownership object | Refuse without platform calls; do not reset ownership |
| W03 | Hardware read fails, existing nonzero period, invalid automatic-mode value | Refuse; no attempt to take over another watchdog |
| W04 | Arming begins | Disable automatic feeding, set trusted period, read back actual period and automatic mode; only a positive period within the trusted ceiling is accepted |
| W05 | Any failure after arming begins, including readback drift | Retain unsafe ownership; never restore, disable, retry, or claim reclamation |
| W06 | Heartbeat before admission deadline | Feed only in armed state; read back period and automatic mode every time |
| W07 | Admission at or after exactly 120 seconds, or backwards/failed clock | Never enter committing; expiry selects recovering, clock uncertainty selects unsafe |
| W08 | Timely admission | Feed once before entering committing; admission is not confirmed success |
| W09 | Expiry or ordinary heartbeat while committing, even after 120 seconds | Never select rollback; ordinary heartbeat cannot feed |
| W10 | Known synchronous commit progress after deadline | Permit feeding only once per ordered completed file-sync, namespace-publication, directory-sync, installed-verification boundary; no new durable-settlement deadline |
| W11 | Repeated/skipped progress, unknown outcome, or failed progress feed | Unsafe; no subsequent feed, expiry/replacement claim, rollback or success |
| W12 | Recovering or unsafe ownership | No heartbeat/admission/commit progress; no implicit disarm/reset |

Progress calls are private trusted guardian integration points, not client claims
or durability receipts. The future publisher must call them only after the named
synchronous operation has completed with known success. A stage cannot feed while
that operation is blocked. No helper/stock daemon may feed independently. Only the later actual terminal writer can request known release after all four
durable/installed progress boundaries. Unknown outcomes retain ownership.

## Source checks and containment

The focused C test links the production watchdog owner and refusal gates to a
fake platform translation unit. It does not link the OpenBSD adapter. All clocks,
watchdog reads and writes are in-memory literals. It performs no sockets, native
operations, signals, process discovery, filesystem writes or background work.
Compilation and the single fake executable use a fresh retained ignored build
directory; compiler/test owners and command deadlines are reviewed separately.
Host syntax checking does not qualify the OpenBSD branch or hardware behavior.

## Remaining production/acceptance gates

The real adapter requires OpenBSD 7.9 AMD64, exclusive device ownership, actual
hardware availability/period qualification and sole feeding. A timer bounds only
the qualified last-feed-to-reset-initiation behavior, not completed rollback or
boot time. Reset/controller fencing and filesystem crash durability must prove
that old commands cannot publish after boot selects authority. No cancellation,
reaping, checksum, timestamp or observed PF ruleset substitutes for those proofs.

A root-owned recovery-first boot gate must own both forwarding admission and
managed PF loading before normal sysctl/network/PF startup can override it. It
must validate authoritative journal/commit lineage and protected bundles, restore
the selected policy, clear states and verify actual installation. Ambiguity blocks
forwarding. No such positive gate is implemented here. No host/hypervisor reset is
authorized if a guest watchdog is absent. Capture, old-producer lineage and stock
PF/deferred #97 remain unchanged.

## Integrated terminal source amendment

The private same-owner current check corroborates hardware without feeding or
creating qualification. A known-safe recovery can transition from armed/recovering
without accepting a new deadline. Only actual previous installation/clear/map
enters recovery-settling; it may use the same ordered four known synchronous
progress feeds. Ordinary recovering/unsafe heartbeat/admission remains forbidden.
Committing and recovery-settling never select a competing rollback.

Known terminal release requires the actual writer's progress4 after exact durable
head and actual installed verification. It corroborates the same armed period and
automatic mode, requests period0 once and requires zero/automatic0 readbacks.
Unknown release is unsafe, never restoration/retry/success. Original deadline and
period history remain data; no qualified hardware/profile provider is issued.
Focused in-memory tests cover both source terminal branches, ordered progress,
late settlement, zero-release failures and refusal after unknown outcomes.

The real fixed adapter accepts zero for this known terminal disarm, while
negative periods remain refused before any OS call. Retained OpenBSD primary
`share/man/man4/watchdog.4` states that setting `kern.watchdog.period` to zero
disables the timer. A separate fully intercepted fixture compiles the actual
native adapter body and links the actual watchdog owner: it covers zero write
and readback, terminal release, errors and unsupported-profile refusal. Its
fixture MIB numbers are not native ABI evidence; all identity, uname, sysctl and
clock calls are replaced before compilation, and no runtime test bypass exists
in the production adapter. Hardware disarm and OpenBSD8.0 support remain
unqualified.
