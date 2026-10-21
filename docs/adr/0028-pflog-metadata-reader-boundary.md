# ADR 0028: fixed PFLOG metadata reader proposal

Status: **Fixed-guardian/confirmed-only/pre-arm semantics adopted 2026-10-21;
implementation and remaining mechanism/proof gates incomplete.**
Date: 2026-10-20. Refs Core #46 and the prerequisite Core #45.
Read the [requirements](../milestones/M2/bounded-logging/metadata-reader/PRD.md),
[engineering design](../milestones/M2/bounded-logging/metadata-reader/EDD.md) and
[Test Design](../milestones/M2/bounded-logging/metadata-reader/TDD.md) together.
This document authorizes no executable, account, device access or runtime work.

## Problem

L-P01/1 compiles explicit-deny samplers, but the preview has no installed-policy
authority, metadata reader or usable logging capability. PFLOG contains private
fields and lacks an installation generation tag. Existing M1 PF read helpers,
management credentials and socket admission do not grant packet capture.

## Adopted boundary and proposed realization

Use one fixed base-C foreground reader, `/usr/libexec/arxwall-log-reader`, launched
only by the future independently owned root guardian. It opens only the fixed
pre-existing `pflog0` BPF sink, installs a restrictive filter before attachment,
receives at most a 44-byte PFLOG prefix, permanently drops privilege and emits
one bounded sanitized batch. There is no caller-selected filter, native command,
daemon, listener, generic broker, remote dependency or Core-accessible BPF FD.

Propose dedicated UID/GID 32763, empty supplementary groups and the fixed empty
jail `/var/empty/arxwall-log`. These are proposed allocations, subject to native
namespace and identity qualification; they are not installed accounts. The
guardian's private inherited grant binds its confirmed installed artifact and
the exact sampler catalog. A Core request cannot create or authenticate a grant.
The packet specifies a future required interface, not an existing Core #45
operation or an implementation of the guardian's independent authority.

Collection is permitted only during a confirmed installed-policy epoch, with
complete producer-lineage qualification. Before arming any policy change the
exclusive writer must invalidate the epoch, stop the reader and independently
establish terminal cleanup. Uncertain cleanup refuses the new apply **before
arming**. No reader exists during activation, confirmation or recovery; an
already-armed watchdog never waits on reader cleanup. This deliberately makes
new-apply availability depend on prior reader cleanup. Missing collection alone
does not change packet decisions or prevent ordinary confirmed-policy operation.

## Maintainer adoption and exact limits

The maintainer was asked on 2026-10-21:

> Arxwall: collect only confirmed capture data through a fixed guardian boundary,
> and refuse to start a new apply if old-reader cleanup is uncertain. This means
> capture gaps and potentially delayed applies; an already-armed recovery watchdog
> must never wait for capture cleanup. Approve that tradeoff? Installed-policy
> authority and producer-lineage proof remain required.

The maintainer replied **"approved both."** at10:12:16UTC, approving this and the
separate Nomvium semantics. Trusted session evidence:
question Sentinel_a46b2e30ae8c819187c49a2f0a084d4c at10:07:07UTC;
reply Sentinel_f9c45d2493008191a9dee875ddf14450. Neither approval permits live
security changes, capture execution or deployment.

The approved source-design directions are:

1. Keep capture within the future fixed guardian's independently held boundary,
   collecting confirmed data only. This selects the boundary, not an existing
   BPF capability, installed-map authority or qualified reader identity/confinement.
2. Refuse a new apply before arming if prior reader cleanup is uncertain; an
   already-armed recovery watchdog never waits. Continuous transition capture
   is outside this adopted scope.

Buffer, rate, encoding and metadata-minimization defaults in the design are
engineering choices. They do not establish either authority decision. The
remaining mechanism proposal stays Draft for review. Installed-map authority,
complete old-producer exclusion and native privacy/lifetime/resource proof remain
mandatory; neither adoption nor a design merge qualifies capture or a runtime grant.

## Why a new descriptor is insufficient

Stopping/reaping userspace and discarding old BPF buffers remove queued capture
state. They do not exclude a kernel producer already evaluating an old rule.
Retained 7.9 source supports a narrow argument: fresh plain PF_MATCH sampling
copies through BPF synchronously while holding the PF write lock, also required
for replacing the active ruleset. Other log paths run after PF_UNLOCK and may
retain old ALL-state rule pointers. A new descriptor, repeated checksum or
ordinal, state clear alone, grace timer or caller boolean cannot bridge that gap.

`G-PRODUCER` therefore remains unresolved for complete installed-profile/state
lineage and all admitted producer paths. Unknown lineage keeps attribution
unavailable. This proposal does not select a new kernel mechanism, trigger a
state flush or broaden the stock PF 7.9 baseline. Core #97 stays deferred.

## Consequences

Native ABI/filter privacy, exclusive sink and writer ownership, trusted mapping,
privilege drop, descriptor lifetime, producer exclusion and resource behavior
must pass the linked gates before implementation is described as usable capture.
The reader may report sampled explicit-deny **matches** only; it cannot report
final packet disposition, denied-traffic totals or a strict kernel work bound.
Public journal/management contracts and retention remain separate follow-up work.
