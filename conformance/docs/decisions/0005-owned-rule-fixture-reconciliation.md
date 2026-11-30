# Owned rule failure fixture reconciliation

Status: Proposed Conformance qualification method for review with this PR.
Related: [Test Design](../testing/M1-public-worker-failures.md),
[existing rule composition](0004-independent-rule-composition.md) and reviewed
[Core ADR 0019](https://github.com/gonz0w/arxwall-core/blob/main/docs/adr/0019-fixed-rule-listener-dispatch.md).

The fixed supervision matrix proves seven standalone worker outcomes. The next
deliverable verifies five denied-worker outcomes through the real listener and
same Core/CLI/Console. Each failed dispatch retains the interlock and stops the
listener. Testing several such failures requires explicit fixture reconciliation;
it must not resemble automatic product recovery or erase a failed marker.

Only the trusted root controller in the owned disposable VM performs this action.
Pause the independently owned idle Core, confirm its real/effective UID/GID 65534,
stopped state and absence of direct children, and require the owned listener's
exit/reap plus independent absence of reserved worker identities. Before recovery,
remove only the owned stopped socket and require listener restart to refuse with
exit 70 while the original marker remains `!`.

Open that regular root-owned 0600 singly linked marker without following links,
acquire its exclusive nonblocking flock, and confirm the named inode matches the
held descriptor and contains exactly `!`. Rename it to the case's fixed absent
archive path. Keep the descriptor open while creating a new empty marker with
exclusive creation at the original fixed path. Verify the archive still has the
same inode/metadata/content, and the new marker is a different safe inode. No old
marker is truncated or overwritten. Any disagreement aborts; no injected fault or
reconciliation assertion is retried. Archives remain intact through final teardown.

Install the hash-checked normal image only after independent worker cleanup.
Start a fresh owned listener, resume the same Core, and require actual native
counter brackets plus selected API/CLI/full/fragment Console and paging agreement.
Source/client authority and successful fact timestamps remain explicit. Recovery
does not upgrade a stale selection or quietly substitute current facts for it.

This extends test-only reconciliation allowed by Core ADR 0019. The original
single-failed-dispatch profile still leaves its marker intact at shutdown; its
historical receipts retain their scope. This adds no Core reset endpoint, product
command, installed service, state repair loop or privileged operation in HTTP.
No production path, clock, PF policy, route, interface or native service changes.
Arbitrary escaped processes/capabilities, active kernel ioctl interruption,
power-loss durability and complete hostile containment remain outside this fixture.
