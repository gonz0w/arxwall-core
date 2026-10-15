# Native ntpd authority and command-bound research

Date: 2026-10-15. Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42)
and [Core PR #81](https://github.com/gonz0w/arxwall-core/pull/81).
Design: reviewed [service-health packet](../../milestones/M1/service-health/README.md),
[ADR 0023](../../adr/0023-service-health-evidence.md).
[Sanitized machine receipt](ntpd-authority-research-2026-10-15.json).

The fixed native experiment qualifies the authority/owned-capture subset of
HLTH-R01/R03 at executed Core
`dca02d58383c2abc16412d0f8d4c59cd7e061f31`. It does not qualify a functional
health result, a product collector or the complete Test Design rows. The later
signed evidence commit changes no selected source; the native receipt remains
bound to this executed candidate, not the later PR head or a merge SHA.

## Finding and implementation consequence

On the tested OpenBSD 7.9 AMD64 fixture, root connected to the existing local
ntpd socket, obtained native peer credentials and ran the fixed
`/usr/sbin/ntpctl -s status` command with exit zero. The actual prospective
collector identity from the Core/CLI fixed-rule qualification composition,
real/effective/saved UID/GID 65534 with no supplementary
groups, received a native connection denial; the same utility exited one.
Both observations saw the same socket device/inode/ownership/mode under safe
root-owned ancestry. The utility was a fixed root-owned non-set-ID executable.

| Identity | Actual native connection | Fixed command | Captured stdout / stderr |
|---|---|---|---|
| Root, all IDs zero and no supplementary groups | Connected; getpeereid observed | Completed, exit 0 | 75 / 0 bytes |
| Collector, all IDs 65534 and no supplementary groups | Denied | Completed, exit 1 | 0 / 55 bytes |

Connection errno comes from the separate native connect, never from matching
utility diagnostics. Captured output is uninterpreted: exit zero is not promoted
to synchronized, healthy, accurate, authenticated daemon executable identity or
trusted upstream evidence. Raw replies, peer/socket identities and inventories
remain private. No status request was sent by the separate connect probe.

For this profile, do not add the fixed utility to Core's unprivileged collector
as an available health capability. Preserve unknown functional health while a
separately reviewed narrow read boundary and independent status oracle are
investigated. No root helper, control group membership, permission change,
Core privilege expansion, endpoint or dependency is selected by this finding.
Different profiles and execution identities require their own access evidence;
this experiment does not select a packaged service account.

## Executed gates and provenance

The owned snapshot used the pinned builder 2.1.0 OpenBSD 7.9 AMD64 image, QEMU
11.1.1 TCG on an ARM64 host, four virtual CPUs and 4096 MiB memory. Native
sysctl independently corroborated OpenBSD/7.9/amd64. The receipt records actual
patch enumeration, base-image hash, compiler, selected native headers, executable
and kernel-file hashes; this lane neither updates errata nor establishes a
current-patch support claim. The installed ntpctl manual was present and hashed.
Matching ntpd release source was not installed at the inspected source paths.

All 20 selected input hashes match both the executed Git blobs and unchanged
local files. The current native C probe compiled with base cc, `-Wall -Wextra
-Werror -O2`. Root and collector calls normalized their identities/groups;
stdin/environment/argv and inherited extra descriptor closure were fixed.
The native-spike Go executable was cross-built as the shared launcher's
prerequisite; it was not executed as a health oracle or borrowed as native Go
product acceptance.

Nine fixed synthetic behaviors passed: empty success, text then exit 71,
unbounded stdout, unbounded stderr, stall, direct exit with output-holding
descendant, malformed text, exactly 64 KiB combined output, and signal exit.
The selftest command deadline was 200 ms; real ntpctl commands used three
seconds. Both used a 64 KiB combined capture cap and two-second cleanup bound.
Malformed text remained captured text and supplied no health fact.

Only the owned unreaped command group received cleanup signals, preserving its
PID anchor through signaling. Both capture pipes reached EOF, the owned direct
child was reaped, and a complete bounded native KERN_PROC_PGRP observation found
no remaining group members within the same cleanup deadline. After reaping,
the numeric group ID was observation-only. This does not prove containment of
escaped descendants or uninterruptible kernel calls.

Four additional entry refusals passed: no argument, unknown argument, extra
argument, and an unprivileged attempt to invoke the root research entry. Each
returned exactly exit one with empty output and diagnostics.

Five exact selected comparisons passed: configuration files, main PF rules,
forwarding flags, the complete canonical accounting-name set, and ntpd config/
drift-file hashes. Numeric route topology also remained unchanged; rendered
route reference/use counters may change. The census runs one fixed native ps,
then sorts/deduplicates exact complete name lines on the host without filtering
names. Original raw snapshots stay private. Bootstrap-key refusal, source
closure, owned VM teardown and immutable base-image verification passed.
No daemon was started/enabled, socket permissions relaxed, clock/configuration
changed, remote probe sent or rc script evaluated by the experiment.

Portable validation passed `make check lint test secrets go-check`: 81 Python
tests, including six research regressions, Go tests with/without CGo, formatting/
vet and OpenBSD AMD64 cross-builds. Final profile-guard edits also passed the six
targeted research regressions. PR CI separately runs the existing race/nine
bounded fuzz gates. These checks do not establish additional native support.

## Failed attempts preserved

1. `ab95d0052b3d5a2c881b8b7cd83976291258be91` completed both access probes,
   nine capture cases and four refusals but failed process-name preservation.
   The changed names were not retained, so the precise cause was not isolated.
   Other selected comparisons, source closure, bootstrap refusal, owned VM
   teardown and base integrity passed. The original receipt remains unqualified.
   Source review found that a guest `ps | sort` census races the sort process's
   own appearance against ps. The repair canonicalizes the full census on the
   host and retains raw snapshots, without claiming this was the isolated cause
   of that attempt. It also strengthens owned cleanup with native group absence.
2. The repaired candidate `dca02d58383c2abc16412d0f8d4c59cd7e061f31` stopped
   during preparation on an SSH connection timeout, before the baseline/probes.
   Its private failure artifact is retained and no completed native receipt is
   claimed. A fresh third attempt used the identical signed candidate and passed
   every mandatory gate. No failed preservation assertion or injected fault was
   retried or waived inside an attempt.

## Remaining acceptance

HLTH-R01's matching release-source/grammar and intended daemon-peer identity
review, HLTH-R02's independent native status decoder and actual synchronized/
unsynchronized semantics, and HLTH-R03's fake-endpoint status admission/replacement
remain open. There is no health-output parser in this experiment. The proposed
4,096-byte line/64-line health grammar bounds therefore are not qualified by
opaque capture; only the combined byte/deadline/cleanup bounds were exercised.

A reviewed product privilege/confinement decision, exact public contract/vectors,
shared collector/cache/API/CLI and Console implementation, independent Conformance,
full forwarding/restart/resource/browser/hardware acceptance and the other
services' functional health remain open. Snapshot preservation is not traffic
continuity, CPU/RSS/p95 or appliance qualification. Services v1 remains unchanged
with unknown health/enablement; Core #42 and M1 remain open.
