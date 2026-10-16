# Configuration authority and recovery

Status: Proposed. Date: 2026-10-08. Applies to M2 and later mutations.

## Proposed decision

Use explicit ownership, versioned desired state, inspectable generated files,
generation-bound plans, native syntax validation and an independent recovery
supervisor. Track active, confirmed and persistent generations separately. Require
explicit confirmation after a fresh authenticated management connection; timeout
restores the last confirmed configuration through a tested native recovery path.
A controller restart does not disarm recovery.

## Why

Syntax-valid rules can still block management. A timer in the HTTP process fails
with that process. PF reload alone does not atomically update interfaces, routes,
daemons, boot files or state tables. M2 must specify the journal, deadline, startup
order, locking, crash consistency and state effects and test each interruption.

## Alternatives and gates

Direct edits and save/apply buttons are insufficient for remote recovery. A fixed
permanent broad management bypass would reduce lockout risk but broaden exposure.
A plan must explicitly account for the operator's management path without granting
access from untrusted zones. M1 remains read-only until the M2 packet and recovery
acceptance are reviewed. No mutation or boot behavior is implemented by this ADR.

## M2 proposal packet

The [M2 packet](../milestones/M2/README.md),
[typed ownership proposal](0025-typed-policy-ownership.md) and
[independent recovery proposal](0026-policy-recovery-transaction.md) specify the
next review boundary. They remain proposed; they do not implement mutations or
qualify recovery, state effects, fresh-path verification or boot ordering.
