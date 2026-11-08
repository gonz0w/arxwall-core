# One product repository with independent programs

Status: Accepted for source consolidation under [Core issue #120](https://github.com/gonz0w/arxwall-core/issues/120).
Date: 2026-11-07. Owner: Cam (@gonz0w).

## Decision

Use the existing private `gonz0w/arxwall-core` repository as the Arxwall product
repository. Keep Core at the root, Console in `console/`, and Conformance in
`conformance/`. This replaces only the separate-repository choice in
[ADR 0001](0001-program-boundaries.md). Its OpenBSD, independent-client,
privilege, licensing and deliberate-release boundaries remain.

Retain the three Go modules and module paths, toolchain pins, binaries and
component policies. Do not introduce a Go workspace, cross-module replacements,
shared implementation oracle or new runtime dependency. Console remains an
unprivileged public-management client; Conformance keeps independently computed
assertions and black-box public interfaces. Core internals remain internal.

## Reason and alternatives

One repository permits an atomic source revision and review for a product change,
with one backlog and front door. Keeping three repositories would preserve the
existing layout but continue separate contract coordination and repeated tooling
changes. Moving Core into another directory or merging Go modules would add
unnecessary migration risk; neither is needed for this consolidation.

## Verification and consequences

The root workflow is the only active GitHub workflow location. Required full
verification runs all three components serially. Component `make` commands still
run from their component directory. Root Go `./...` does not traverse nested Go
modules, so it is not the complete product gate. Nested GitHub metadata remains
preserved source, not active platform configuration. Root policy applies across
the repository; component policy adds its existing obligations.

Source consolidation is not OpenBSD-native, browser, performance, security or
appliance acceptance. Existing held PRs and exact-source receipts retain their
status. Native harness path changes need fresh qualification before use; old
three-repository receipts do not qualify this tree. Separate binaries and release
qualification remain even though source revisions can now be atomic.

The [migration record](../engineering/repository-consolidation.md) identifies
inputs, held work, preserved history and cleanup gates. Do not delete or archive
original repositories as part of source integration.
