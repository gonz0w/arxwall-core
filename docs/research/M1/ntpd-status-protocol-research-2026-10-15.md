# Release-pinned native ntpd status protocol research

Date: 2026-10-15. Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42).
Design: reviewed [service-health packet](../../milestones/M1/service-health/README.md),
[ADR 0023](../../adr/0023-service-health-evidence.md).
[Machine receipt](ntpd-status-protocol-research-2026-10-15.json) and
[experiment/Test Design](../../../tools/native-ntpd-protocol/README.md).

First-candidate scoped qualification passed at executed Core
`c7fbca1762ba15a6ea72db968c14336108437657`. Two independent native protocol
observations bracketed and agreed with a fixed ntpctl status capture. The actual
daemon reported unsynchronized. Both protocol reads completed after permanently
dropping all real/effective/saved UID/GID values to 65534, clearing supplementary
groups, locking empty unveil and applying stdio pledge. Root was used to validate
and connect the fixed endpoint before any request bytes were sent.

This qualifies source/protocol/privilege-drop research subsets of HLTH-R01/R02/
R03, not a product helper or functional-health acceptance. The signed evidence
follow-up changes no selected source. The native receipt remains bound to the
executed commit, not a later PR head or merge SHA. Historical
[authority evidence](ntpd-authority-research-2026-10-15.md), including its failed
attempts, keeps its original scope and candidates; it is not upgraded by this run.

## Authenticated release inputs and source findings

The official [7.9 checksum list](https://cdn.openbsd.org/pub/OpenBSD/7.9/SHA256)
identifies the exact [release source archive](https://cdn.openbsd.org/pub/OpenBSD/7.9/src.tar.gz).
The 204,451,355-byte archive's SHA256 is
`fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b`.
The host verified the entire compressed archive before reading only nine fixed
regular-file members with their own pinned hashes. Unknown archive members were
not extracted; missing, duplicate, linked or changed selected members fail closed.

Inside the owned VM, base signify verified and extracted the embedded
[signed checksum list](https://cdn.openbsd.org/pub/OpenBSD/7.9/SHA256.sig)
using the installed OpenBSD 7.9 base public key. The key and verified manifest
matched the pinned hashes. This authenticates the manifest whose archive hash
the host checked; no trust-store changes or source packages were installed.
Unmodified upstream notices remain in cached/staged headers; [NOTICE](../../../NOTICE)
and [pins](../../../tools/ntpd-source.json) record attribution and provenance.

Reviewed release members include `usr.sbin/ntpd/ntpd.c` revision 1.143,
`ntpd.h` revision 1.155, `control.c`, `ntp.c`, the ntpctl manual and base
`lib/libutil/imsg.h`/`imsg.c`. The source establishes these narrow facts:

- ntpd.c dispatches the ntpctl entry by program name. Its status formatter reads
  a native `ctl_show_status` payload; the control dispatcher builds that report
  for IMSG_CTL_SHOW_STATUS. No clock-adjustment operation is sent by this probe.
- This ABI uses four 32-bit imsg header fields, including a 32-bit length with a
  descriptor marker, rather than assuming an older length/flags layout. Native
  static assertions corroborated a 16-byte header, 48-byte status and operation 10.
- The status payload has native padding. The observer ignores padding and emits
  only selected typed fields privately; it does not forward native structures
  as a public contract or treat padding as a canonical value.
- Local synchronized/unsynchronized status, peer/sensor counts, optional
  constraint branches and clock-offset formatting have distinct semantics.
  Unsynchronized is a valid reported condition, not a collection error or proof
  that every network function is unhealthy.

Installed imsg and ntpctl manual hashes matched the release inputs. Executable,
header, key, compiler and kernel-file hashes are recorded. This does not prove
the exact installed daemon binary was reproducibly built from those sources;
actual reply/bracket tests separately establish this fixture's compatibility.

## Actual native observations and transport cases

The fixed root-owned endpoint had safe root-owned ancestry, mode 0660 and one
link. Root peer credentials and unchanged socket device/inode/ownership/mode were
corroborated around connection. These are trusted-namespace observations, not
executable identity or a continuous replacement-proof authentication claim.

Before any request or reply, each observer permanently dropped all saved IDs,
then locked empty unveil and pledges. The fixed request and response fit the
three-second monotonic observation deadline starting before socket inspection.
Two protocol observations agreed with the intervening bounded root utility on
selected synchronization/count/constraint facts. Unsynchronized clock-offset
text fit the native bracket with at most 0.000500001 ms rounding tolerance.
Raw replies, count values, peer/socket identities and diagnostics stay private.
Dynamic constraint-time offset text is grammar-checked, not an independent clock
accuracy measurement.

Nineteen actual socketpair cases passed with exact outcomes, checked complete
status requests and reaped owned children: synthetic synchronized/unsynchronized
positives, malformed operation/length/descriptor marker/peer/sender IDs,
invalid boolean/count/stratum/time, NaN/Inf, truncated/duplicate/empty frames,
stalled peer and an actually sent descriptor. A separate failed root-regain
attempt corroborated irreversible UID drop. Four additional entry/authority
refusals returned exactly exit one with empty output/diagnostics.

The real daemon retains its stream. The observer rejects extra bytes delivered
with the frame or already queued at completion; it cannot require EOF or qualify
later packets. Ancillary/truncated input causes immediate process exit, never
accepted facts or descriptor use. Synthetic receive workers used stdio/recvfd to
corroborate descriptor delivery and explicit rejection; actual daemon observers
used stdio only. This is not a kernel FD-policy test under the observer pledge,
an exhaustive confinement proof or an escaped-descendant containment test.

## Candidate and preservation

All 25 selected input hashes match both executed Git blobs and unchanged local
files. Base cc compiled first-party observer C with warnings as errors and no
explicit additional libraries. Three unmodified verified ntpd headers supplied ABI declarations;
no upstream implementation or external library was linked into the observer.
The shared launcher's Go prerequisite was cross-built, not executed or borrowed
as native product acceptance.

The recorded profile is OpenBSD 7.9 AMD64, pinned builder 2.1.0, QEMU 11.1.1 TCG
on ARM64, four virtual CPUs and 4096 MiB memory, with actual patch enumeration.
No errata update or current-patch support claim follows. The VM had no host
mount, bridge or outbound network. No ntpd start/enable, clock/configuration/
socket-permission change, rc script evaluation or remote probe was introduced.

Five exact selected comparisons passed: configuration files, main PF rules,
forwarding flags, complete canonical accounting-name set and ntpd config/drift
hashes. Numeric route topology also matched; changing rendered reference/use
counters are not topology changes. Selected native executable/header/key hashes,
source closure, bootstrap-key refusal, owned VM teardown and immutable base-image
integrity passed. There were no failed attempts for this protocol profile.

Portable gates passed `make check lint test secrets go-check`: 87 Python tests,
six new protocol/source/receipt regressions, Go tests with/without CGo and
OpenBSD AMD64 cross-builds. Final receipt-guard edits passed the targeted six
regressions. Existing race/nine bounded fuzz gates run separately in PR CI.
These are portable/cross-build checks, not additional native qualification.

## Remaining decision and acceptance

The tested profile permits a connected handle opened by root to be used after
permanent drop. This makes a narrow fixed worker worth reviewing; it does not
authorize a product root helper or passing the raw control descriptor to Core.
Keep that capability inside any future reviewed worker and return only bounded
typed results. Caller authentication/admission, supervision, reconnect/recovery,
privilege/confinement policy and the exact public contract/vectors still need
their identified review before product implementation.

Actual synchronized state and native sensor/median-constraint branches were not
induced or qualified; their positive fixtures were synthetic. Independent clock
accuracy, upstream trust and NTP serving are unqualified. Fake endpoint
replacement, kernel confinement attacks, installed identity/services, shared
collector/cache/API/CLI/Console, independent Conformance, full forwarding/resource/
browser/hardware and other service-health acceptance remain open. Snapshot
preservation is not a traffic or performance test. Services v1 stays unchanged
with unknown health/enablement; Core #42 and M1 remain open.
