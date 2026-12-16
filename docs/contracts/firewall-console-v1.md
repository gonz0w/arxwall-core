# Firewall change relay v1

[Core #47](https://github.com/gonz0w/arxwall-core/issues/47) and
[Console #140](https://github.com/gonz0w/arxwall-core/issues/140) implement a
narrow handoff to the [existing guardian](../milestones/M2/guardian-activation-dispatch-source.md).
This is a subset of the [M2 design](../milestones/M2/EDD.md) for CHANGE-01.
The broader [job API](change-plans-v1.md) remains proposed.

## Contract

Only the explicitly selected commissioned change relay admits the
separate review bearer. The foreground entry and the supervised worker use
the same listener admission. The planning reader and observation scopes stay
unchanged. Use the existing literal loopback listener and browser refusal
rules. POST canonical Go JSON to `/api/v1/firewall-change` with the normal
backend request marker and explicit length. Supply version 1, operation,
session (a one-way binding to a signed-in Console session), epoch, sequence,
confirmed_revision, plan, candidate_revision, policy and disconnect in order.
Use empty strings and false for unused fields. Reject duplicate, missing,
noncanonical or unexpected fields. Only plan accepts policy v1 JSON text.
Limit requests to 1 MiB and policy to 256 KiB. Responses remain bounded
to 2 MiB. Never send an administrator secret or native input.

| Operation | Preconditions and outcome |
| --- | --- |
| current | Read the actual confirmed tuple. Start with a supplied policy draft. |
| plan | Compare that exact tuple, reject unchanged intent, submit one observed plan under a new private key. |
| check | Consult the retained attempt for this session. Return compiling, review, closed, confirmed, restored or unavailable. |
| open | Require the original tuple, reviewed plan and candidate, and disconnect acknowledgement. Check again before opening an independent LAN review exactly once. |
| withdraw | Require the same identity as open, with disconnect false. Close a ready review before handoff. Return closed only on verified retirement. |
| status | Read the outcome of open or withdraw with the same original tuple, plan and candidate, and disconnect false. Return closed, confirmed, restored or unavailable. |

The Console uses `check` to find the retained attempt for the signed-in
session before a plan ID is available. After a decision it uses `status`
so an old tab cannot report another plan's outcome. The original tuple
on the request stays fixed even when a confirmed or restored result
advances the sequence by two. Restoration must select the original
revision. Closure must retain the original sequence and revision.

## Withdraw before handoff

The relay serializes withdrawal with opening LAN review. Each requires
the matching session, current authority and exact ready attempt. The
first decision consumes the relay's ability to issue either operation.
A lost reply permits status reads only. A stopped relay loses the binding.

Private V2 operation 13 uses operation 11's framing with the original key,
authority and 32-byte plan ID. Only the original observed plan with an
idle dispatcher and no outstanding artifact stream qualifies. On withdrawal
the guardian stops and retires the plan through its original owner. The
owner retains the spent key. A partial drain cannot acknowledge success.
No grant, PF operation or recovery action is requested.

The relay requires an IDLE reply with the unchanged tuple and operation
9 phase 3 for that exact, retired, unconsumed attempt. A later status
read requires both facts again. The closed state describes the observed
result without attributing a cause. A missing or inconsistent result
stays unverified. Deploy matching Console, Core and guardian versions
together. Older peers can refuse the new operations. Never fall back to
opening a plan or repeating a decision.

## LAN handoff

A single in-memory owner serializes submissions. Loss of that owner loses
the tracking context. Never repeat an uncertain open or infer success from
a timeout. The verifier authenticates the actual operator independently on
the confirmed management address and again on a fresh connection after
activation. Keep the address fixed for this flow. Withholding confirmation
lets the guardian recover at its original 120-second deadline. Console
cannot extend it, provide a receipt or force a competing rollback.

## Process ownership

The opt-in OpenBSD service runs `supervise-changes` under `_arxcore` after
guardian readiness. It starts only `changes-worker` and holds the same
exclusive profile lease as `supervise-planning`. Both workers inherit a
locked descriptor and an EOF stop signal. Each replacement repeats input
and guardian admission. The existing bounded restart budget applies.
Provisioning the change credential never upgrades a planning worker.

The operator Console remains a separate unprivileged client. A replacement
worker cannot replay a plan or reconstruct an earlier in-memory receipt.
After a cold boot, verify the retained commit and current revision using a
fresh authenticated read. The guardian owns the deadline and persistent
selection independently of either client.

## Review and acceptance

Bind the plan view to the actual guardian key, submitted canonical candidate,
confirmed revision, sequence and epoch. Verify the compiler output, explain
management changes, show exposure and the native difference. Require the
old compiled bundle to match before using it as a comparison.

The private V2 source read (operation 12, ARXGV02) uses the same 512-byte
header as operation 8 and the exact retained plan ID. Its four lengths
identify confirmed policy, candidate policy, candidate facts and confirmed
facts. Preserve operation 8 for existing readers. Recompile both sources
separately. Check both complete framed bundle hashes and candidate PF hash
before disclosing any diff. A missing section or stale binding refuses the
whole response. The new read has one nonrenewable ten-second transfer
window for guarded material reads. The request budgets are 12 seconds for
the source socket and 18 seconds for Core. Console gives this request
22 seconds. Opening the LAN review uses two ordinary four-second read
budgets and up to eight seconds for the single operation 11 acknowledgement,
within the same 18-second Core deadline. Never replay an uncertain open.
Plan expiry, verifier challenges and the 120-second recovery timer keep
their existing limits.

Only a known released activation for this exact attempt can report confirmed or restored.
Unknown results require reconciliation with the recovery console.

Test C-DRIFT and C-AUTHORITY with wrong roles, malformed frames, changed
generations, wrong session, repeated actions, disconnect refusal and lost
replies. Exercise keyboard and no-script paths and verify the HTTPS forms
preserve same-origin POSTs. Independent installed acceptance under #45 and
#46 still requires real PF, fresh LAN authentication, a withheld confirmation
and a verified recovery across restart.
