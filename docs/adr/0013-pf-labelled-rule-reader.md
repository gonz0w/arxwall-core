# ADR 0013: Bounded native labelled PF rule reads

Status: Proposed implementation candidate. Date: 2026-10-10.
Related: [PF helper](0005-pf-read-helper.md),
[Test Design](../milestones/M1/pf-rules-TDD.md).

Add a fixed `PFReader.ReadRulesBeforePledge` capability to the owned read-only PF descriptor.
This increment qualifies the native boundary before extending the private helper
protocol, immutable cache, public API or Console. Those consumers still expose
aggregate PF facts only. No new dependencies or executable commands are added to
the product.

Read the main ruleset only. Its empty anchor is fixed in C, never caller selected;
nested anchors and unlabelled rules are excluded from returned counters. Report
that scope explicitly. Preserve duplicate labels as separate rows, identified by
their native rule number within this read. A label is descriptive text, not a
unique key or a stable identity across reloads.

Use native headers and fixed `DIOCGETRULES`, sequential `DIOCGETRULE` and
`DIOCXEND`. Zero every ioctl structure, keep action zero, and never select
`PF_GET_CLR_CNTR`. OpenBSD's [PF interface](https://man.openbsd.org/OpenBSD-7.9/pf.4)
requires explicit release of rule-read tickets. Every acquired ticket is released
on success, overflow, malformed data and read failure. If release fails, close
and invalidate the owned descriptor; do not keep using a capability that could
leak tickets. Close and reads share the reader mutex.

Bound a read to 4096 scanned main rules and 512 labelled rows. Exceeding either
returns a distinct limit error and no partial facts. Validate ascending native
rule numbers, bounded valid UTF-8 labels without control characters, and coherent
end-of-list. Empty successful results remain distinguishable from failure.
Per-row fields are evaluations, packets/bytes in and out, and state creations;
retain unsigned 64-bit values without summing or rounding them. These are raw
counters, not rates or an assertion of effective protection. Their meaning follows
the [pfctl documentation](https://man.openbsd.org/OpenBSD-7.9/pfctl.8).

Native busy/ruleset changes (`EBUSY`) invalidate the whole read. No retries,
product subprocesses or extra pledge promises are introduced. The direct binding
does not itself provide a deadline, and counters are sequential reads rather than an atomic
traffic snapshot. Reload/reset continuity, anchor coverage and truncation policies
for the future public contract need their own design.

## Native finding and process boundary

The initial native candidate aborted when attempting rule reads after pledge.
OpenBSD's [pf pledge ioctl list](https://github.com/openbsd/src/blob/master/sys/kern/kern_pledge.c)
includes `DIOCGETSTATUS`, but excludes the rule-read/ticket-release operations.
This is verified independently on the pinned native kernel using a standalone
diagnostic probe with the `error` promise: `DIOCGETRULES` returns ENOSYS. The
production aggregate helper does not use error mode and retains its existing
`stdio unix recvfd pf` policy. Adding other ordinary promises does not authorize
these ioctls. Never invoke this reader from that permanently pledged helper.

The qualified test worker opens PF during fixed startup, permanently drops IDs,
locks an empty filesystem view, performs bounded reads without pledge, closes its
PF descriptors, then pledges `stdio` before emitting sanitized counter fields and
exiting. The pre-pledge read phase has less syscall restriction than the aggregate
helper. This increment is a native component, not a production worker or a claim
that empty unveil replaces pledge. A separate reviewed one-shot worker/broker
design must enforce fixed startup/environment, no caller-controlled inputs, a
process deadline and closed capabilities before handoff. Keep network-facing
processes and long-lived transport outside that unpledged collection phase.

Qualification installs synthetic rules and generates loopback traffic only during
disposable VM preparation, before the no-change baseline. The product read phase
uses permanent privilege drop and empty unveil for the collection phase, then
descriptor closure and `stdio` pledge for output.
An independent pfctl oracle checks each labelled rule by number, including duplicate
and spaced labels, against before/after counter bounds. Native repeated reads and
the standalone mutation-refusal probe exercise ticket cleanup and the read-only
kernel gate. This is component evidence, not full M1 acceptance.
