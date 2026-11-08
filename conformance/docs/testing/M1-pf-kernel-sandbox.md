# M1 independent aggregate PF kernel sandbox observation

Status: scoped native qualification passed at the exact candidates in the
[native evidence](../research/M1/pf-kernel-sandbox-conformance-2026-10-13.md).
Scope: Conformance #77, bounded child of Core #43, related Conformance #17.
Requirements: M1-003/007/009; PRIV-01, LIMIT-01, NOCHANGE-01, BUILD-01 in the
Core M1 packet, ADR 0005 and aggregate helper Test Design.

A first-party independent C fixture compiles with base cc and the actual OpenBSD
7.9 AMD64 sysctl/proc/pledge headers. It imports no Core code or private native
binding. The root-only executable accepts one canonical positive PID (supplied
only from the controller's owned process handle), or a fixed self-preflight.
After its own stdio/ps pledge it reads exactly one KERN_PROC_PID record and
requires its exact native size and matching PID. It exports bounded typed JSON
containing six actual real/effective/saved UID/GID values, group count, active
pledge, header-decoded promise names, unknown user promise bits, active/locked
unveil and live/not-stopped/not-exiting/not-traced state. No PID, pointer, command,
process row or group identifiers is exported. Invalid authority, args, nonexistent
PID, wrong size or malformed output fails without raw diagnostics.

Every existing helper descriptor snapshot now requires all six IDs 32766, group
count zero, active pledge, exactly stdio/unix/recvfd/pf promises with no unknown
user bits, active locked unveil and live state. Promise order is presentation;
exact unique membership matters. Duplicate/extra/missing/null/wrong-type fields
and incomplete output fail. The oracle's own root-self preflight must observe
root IDs, stdio/ps pledge, inactive unveil and the kernel's locked flag. Native
unprivileged, zero-PID, unknown-argument and extra-argument refusals must each
return exit one with empty stdout/stderr. These new preflight/refusal gates cannot
be omitted or replaced by truthy non-booleans.

At the initial baseline, fixed native `fstat -n -p PID /dev/pf` must identify exactly
one normal FD slot at least three and below 128 in the independently observed
baseline. It must be a character-device row with numeric native device/inode
fields, exactly read plus close-on-exec flags and the fixed file-filter NAME.
Writable, missing-close-on-exec, after-pledge, unknown flags, duplicate rows,
foreign PID/node, special descriptors, unlinked inode or unobserved slot fails.
The capability is checked after all existing peer/malformed/concurrent/descriptor/
idle pressure on the same owned helper and must retain the exact original slot.
The explicitly restarted helper is separately re-baselined and checked; no
cross-process slot identity is inferred.

An owned `/bin/sleep 20` process starts with real/effective/saved UID/GID 32766
and empty groups. Its actual kernel profile must confirm that identity and fail
the helper sandbox oracle. The fixture owns its process group, ten-second context,
two-second WaitDelay and bounded empty stdout/stderr. Exact SIGTERM exit/reaping
is mandatory; failed cleanup invalidates the check. This is a real kernel negative
control, alongside portable parser substitution regressions.

The new mandatory check `pf-helper-kernel-sandbox-and-read-only-capability` follows
idle cleanup and precedes helper outage. All fourteen prior PF checks remain
mandatory; restart recovery also requires the new helper's complete profile.
The strict fifteen-check kind is
`independent-pf-sandbox-concurrent-malformed-peer-denial-freshness-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
Historical receipts retain their original candidates and scope; relabelling a
fourteen-check list or omitting an oracle gate cannot qualify.

Run `make check lint test secrets go-check go-race go-fuzz`; freeze all three clean
signed source closures and run `make native-read`. Require all native component
Test/Fuzz seed groups, nineteen ordinary and fifteen PF checks, both oracle
preflight/authority gates, existing root/controller refusals, observation/config
preservation, bootstrap-key rejection, owned process/listener cleanup, VM teardown,
base-image integrity and unchanged selected source inputs. Hash the actual native
oracle, cc, ps/fstat/sleep, kernel and relevant native headers. Publish only
sanitized candidate-specific evidence after teardown; raw diagnostics stay ignored.

This observes the existing kernel policy and retained capability. It does not
enumerate exact unveil paths, actively prove every forbidden syscall or ioctl,
re-establish hard resource limits/inherited-descriptor absence or prove installed
service packaging. Pledge pf permits more than this helper API; observed pledge
is not by itself a PF write-denial proof. No product policy/configuration/runtime
dependency or installed service changes. Only the owned disposable guest is used;
no live gateway/NAS/compute action. Sustained flood/resources, active-worker
interruption, arbitrary orphan discovery, forwarding/history/browser/hardware and
full M1 remain open. Core #43 and Conformance #17 keep broader unchecked criteria.

Primary source references guide the interpretation; actual recorded 7.9 headers
and execution establish this candidate's scope:
[sysctl.h](https://github.com/openbsd/src/blob/master/sys/sys/sysctl.h),
[pledge.h](https://github.com/openbsd/src/blob/master/sys/sys/pledge.h),
[ps(1)](https://man.openbsd.org/ps.1), [fstat(1)](https://man.openbsd.org/fstat.1).
