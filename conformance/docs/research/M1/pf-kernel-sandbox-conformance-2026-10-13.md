# Independent aggregate PF kernel sandbox qualification

Date: 2026-10-13. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `bec3e9192344d6638c1dd37a9b02489040473f40` |

The [sanitized receipt](pf-kernel-sandbox-conformance-2026-10-13.json) binds actual
execution to 285 frozen source files: Core 134,
Console 38 and Conformance 113. Core/Console
merge signatures and Conformance SSH signature/author DCO were verified. Selected
blobs matched committed source before and after qualification. The evidence
follow-up changes documentation only. No credentials, private paths, PIDs, raw
process/descriptor rows or inventories are published; startup paths are normalized.

All 122 native independent Test/Fuzz seed groups,
nineteen ordinary and fifteen aggregate PF checks passed. Host foundation, Go
build/test/race and seven bounded fuzz targets passed (60 Python tests). The first
host regression caught duplicate kernel JSON keys accepted through the generic
public decoder. A dedicated bounded token decoder now rejects duplicates without
changing public contract decoding; targeted regressions and the complete host
gate passed before the native candidate was frozen. The first native attempt
failed compilation because proc.h required signal definitions first; adding
signal.h and fingerprinting native signal headers repaired the independent
oracle. That guest was torn down and base-image integrity was verified before
rerunning the signed candidate. Both attempts remain in the sanitized receipt.
Native fuzz executes seed
corpora; Core startup suites compile only. Historical receipts retain their
original candidates and scope. Relabelled historical or partial receipts cannot
qualify the strict current fifteen-check profile and mandatory oracle gates.

Actual Core/CLI/helper compilation used CGo on OpenBSD 7.9 AMD64 with Go 1.27.1
and base cc. Verified pure-Go Console/checker/component executables actually ran
on that kernel. QEMU TCG on the ARM64 host used four CPUs and 4096 MiB without
host mounts. Only the owned disposable guest was exercised. No live gateway,
NAS, compute host or installed service was touched, and product policy,
configuration, socket modes and runtime dependencies were unchanged.

The first-party native C oracle independently reads exactly one KERN_PROC_PID
record using the actual recorded sysctl/proc/pledge headers, without Core imports
or private bindings. Every helper descriptor snapshot requires all six kernel
real/effective/saved UID/GID values to be 32766, zero supplementary groups, active
pledge, exactly stdio/unix/recvfd/pf promises without unknown user bits, active
locked unveil and live/not-stopped/not-exiting/not-traced state. Its bounded typed
JSON excludes process identifiers and private kernel rows. Duplicate, missing,
extra, null or wrongly typed fields fail. Native root-self preflight confirms
root IDs and the oracle's own stdio/ps policy. Four actual unprivileged, zero-PID,
unknown-argument and extra-argument calls must each refuse with exit one and
empty stdout/stderr; both preflight and refusals are mandatory receipt gates.

Fixed native fstat filtered to /dev/pf identifies exactly one normal character
device descriptor in the owned helper's observed baseline, at least three and
below 128. It must retain read-only and close-on-exec flags with no write,
after-pledge or unknown flags. Numeric device/inode fields and the exact native
filter NAME are required. Foreign PID/node, duplicate rows, special/unobserved
slots, writable capabilities or missing close-on-exec fail. The same capability
slot is observed initially and after all peer, malformed, concurrent, descriptor
and idle pressure on the same owned helper. Explicit recovery separately
re-baselines and verifies the new helper rather than inferring cross-process
slot identity.

An actual owned base /bin/sleep process has all six IDs 32766 and empty groups.
The kernel oracle confirms its identity but rejects its sandbox profile. The
fixture owns its process group, ten-second context, two-second WaitDelay and
bounded empty output. Exact SIGTERM exit/reaping is required. This kernel negative
control complements portable regressions for saved privilege, groups,
missing/expanded/unlocked policy, substituted metadata and displaced/writable
device descriptors. The new named sandbox/capability gate follows idle cleanup
and precedes outage; all fourteen prior PF gates remain mandatory.

Those prior checks retain missing-helper views, caller/request refusal,
native/public parity, wrong-UID primary/supplementary access, 48 malformed denials,
eight mixed concurrent cohorts (64 exchanges), aged stale selection, sixteen
64-FD messages with sender preservation, exact descriptor restoration, idle
deadline, outage retention, same-Core recovery, restart expiry and owned shutdown.
Ordinary route/counter/API/CLI/full Console checks and counter-oracle preflight/
authority refusals also passed. Configuration, rules, forwarding flags, enabled
services and route topology remained unchanged; SSH can change counters.
Bootstrap-key rejection, owned process/listener cleanup, VM teardown, base-image
integrity and unchanged selected source inputs passed. Actual executable,
native oracle/tool/header hashes are retained.

This observes existing kernel policy and retained descriptor properties. It does
not enumerate exact unveil paths, prove exhaustive forbidden syscall/ioctl denial,
re-establish hard limits or inherited-descriptor absence, prove packaged-service
confinement or discover arbitrary orphans. Pledge pf itself permits more than the
fixed product API, so observed pledge alone is not a write-ioctl denial proof.
Sustained flood/slow-client/resource budgets, active-worker interruption,
forwarding/history-fault requalification, hardware and real browser/accessibility
remain separate. Core #43, Conformance #17 and full M1 remain open.
Conformance #77 owns this scope; see its
[Test Design](../../testing/M1-pf-kernel-sandbox.md).
