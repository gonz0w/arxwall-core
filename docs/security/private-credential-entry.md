# Private credential entry identity

Date: 2026-10-08. Scope: management credential validation follow-up.

Console's new file regression exposed that Go 1.27.1 os.Root.OpenFile can resolve
a symlink to a valid credential inside the root despite the passed O_NOFOLLOW
flag. Core's earlier test used a dangling symlink and did not exercise this case.
An owner-only directory is already required; this is a contract-validation gap,
not evidence of an unauthenticated remote takeover.

Core now inspects management.token using the opened root's Lstat, requires a
regular final entry and verifies the opened descriptor matches that inspected
inode. Existing descriptor owner, 0600 mode, single link, size and canonical token
checks still apply. A changed inode is refused; no-follow is defense in depth
rather than the sole proof of identity. Creation remains exclusive. Both server
verifier and backend/CLI loading use this same validator.

The new regression creates a valid credential, renames it inside the private
directory and replaces its original name with a relative symlink to that file.
Verifier/client loading and exclusive creation must all refuse it; restoring the
regular entry must succeed. Console independently implements the same invariant.
The complete management suite passed on the disposable native guest as part of
the [paired Console qualification](../research/M1/credential-2026-10-08.md).
This changes no public wire schema or native policy.
