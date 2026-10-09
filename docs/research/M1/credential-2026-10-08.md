# Native private credential regression qualification

Date: 2026-10-08. Core candidate:
`5298861b643ef8f9fc1826849790900e05fb321e`.
Paired Console candidate: `f408576a9c27cf2cef518d9461bca20eb1dcdd5a`.

The [sanitized paired receipt](credential-2026-10-08.json) records exact clean
signed/DCO candidate/source/executable inputs. Schema 2 uses SHA-first source-file
records. Raw output, ephemeral credentials and private inventories are omitted.
Qualified source hashes were verified unchanged after the run.

Core's separate root-refusal probe and full unprivileged management suite passed
on disposable OpenBSD 7.9 AMD64. This includes the new regression with a valid
relative in-directory symlink: verifier loading, client construction and exclusive
creation refuse it; restoring the regular final entry succeeds. Existing management
contract/loopback/session-independent request tests passed. Console's independent
file validator passed; all eight paired probe groups passed.

Local repository/lint/Python/secrets, CGo/pure-Go and race gates passed. Native
tests executed pure-Go Go 1.27.1 cross-built binaries on the actual guest kernel.
The pinned QEMU 11.1.1 TCG snapshot had no host mounts or external egress. Its public
bootstrap key was replaced and verified rejected before comparison. Configuration,
PF rules, forwarding flags, enabled services and route topology remained unchanged;
route counters changed with SSH activity. VM disposal and unchanged base-image
verification passed. No persistent product service was installed.

Scope is the [credential validator fix](../../security/private-credential-entry.md),
with synthetic observations for management tests. This is not native inventory/
Console composition, browser acceptance, product confinement, current errata or
full M1 acceptance. Historical receipts retain their original candidate hashes.
