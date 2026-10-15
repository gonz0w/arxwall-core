# Disposable ntpd access research

Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42) and the
[service-health design](../../docs/milestones/M1/service-health/README.md)
reviewed in [Core PR #80](https://github.com/gonz0w/arxwall-core/pull/80).
This is the authority/owned-capture subset of HLTH-R01/R03, not completion of
those rows, a functional-health parser, or a product control-socket operation.
The [exact native receipt](../../docs/research/M1/ntpd-authority-research-2026-10-15.md)
records successful scoped qualification, root access/collector denial and both
failed attempts. Root-only success does not qualify an unprivileged collector.

Run `make native-ntpd` from a clean signed candidate. The existing pinned isolated
OpenBSD 7.9 AMD64 QEMU lane rotates its bootstrap key and has no host mounts,
bridges or outbound network access. Only the existing local ntpd endpoint is
observed. The experiment never starts/enables ntpd, changes socket permissions,
evaluates rc scripts, adjusts time or sends a remote health probe.

The root-only C research entry accepts only root, collector or selftest. It clears
supplementary groups and corroborates all real/effective/saved IDs. Collector
mode irrevocably drops to UID/GID 65534, matching the current Core/CLI fixed-rule
qualification composition. This does not select a packaged service identity or
qualify access under other identities.
It checks fixed root-owned ancestry, non-world-writable socket metadata and the
fixed non-set-ID ntpctl executable. A separate bounded native connect records
actual errno and, on connection, getpeereid. No status request is sent by this
connect probe. The root and collector observations must see the same native
socket device/inode/ownership/mode; absence remains a valid research finding.
Observed peer credentials identify the connection peer, not its executable or
the correctness of a clock. Raw metadata and replies remain private.

Each mode executes only `/usr/sbin/ntpctl -s status`, with empty stdin, fixed
locale/environment and no inherited extra descriptors. Capture has a 3-second
monotonic deadline and 64 KiB combined stdout/stderr cap. The owned command's
group is cleaned while its direct child remains unreaped, preventing PID reuse
from redirecting group signals; both output pipes must reach EOF and the owned
direct child must be reaped within the additional 2-second cleanup bound.
Within that same cleanup deadline, a complete native KERN_PROC_PGRP read must
observe no remaining members of the owned group. After direct-child reaping,
the numeric group is observation-only and receives no further signals.
No observed daemon/PID receives a signal. This is not a proof against escaped
descendants or uninterruptible kernel calls; unresolved cleanup fails the run
and the owned VM is torn down.

The unprivileged selftest exercises nine fixed synthetic command behaviors:
empty success, text followed by exit 71, unbounded stdout, unbounded stderr,
stall, direct exit with output-holding descendant, malformed text, exactly
64 KiB across both streams, and signal exit. Its command budget is 200 ms and
cleanup budget 2 seconds. Malformed text remains uninterpreted capture, never
a health result. Missing/unknown/extra arguments and an unprivileged attempt to
invoke the root entry must each refuse silently with exit one.

Native utility return codes and captured text are not used to infer errno,
service absence or synchronization. Only the separate actual connect reports
connection errno. The receipt explicitly says functional health is unqualified.
Matching ntpd release source/grammar, an independent native status decoder,
synced/unsynced semantics, fake-endpoint replacement/admission, confinement,
public contract, collector/cache/consumers and full preservation/forwarding/
resource acceptance remain separate work. Installed source/manual availability
and the native utility/header/kernel/compiler hashes are recorded honestly.

Before/after selected configuration, PF rules, forwarding flags, route topology,
accounting-name set, ntpd configuration and drift-file hashes remain mandatory.
The census uses one fixed native ps read; the host sorts/deduplicates its exact
complete name lines, without removing names or spawning a racing native sort.
Original snapshots remain private for diagnosis. Changed census results fail
qualification; there is no retry of a failed preservation assertion.
These snapshots are not traffic continuity tests. Background daemon changes
can invalidate an attempt; no check is waived to obtain success. Source closure,
bootstrap refusal, owned VM teardown and immutable base-image verification are
also mandatory. Private frames are saved in ignored `.tools/native-ntpd-private.json`;
the completed private receipt is `.tools/native-ntpd-report.json`. Publish only
reviewed allowlisted assertions, counts, outcomes and source hashes.
