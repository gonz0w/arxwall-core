# Development

Canonical specification and M1 PRD/EDD/Test Design live at the product root in
`docs/milestones/M1/`. Read that packet and root/component AGENTS and CONTRIBUTING
before implementing behavior. Run the following focused commands from this component
directory; use root `make monorepo-full` for all-component verification.

```sh
make tools go-toolchain
make check lint test secrets go-check
```

The initial foundation pins Python 3.14.7 and Go 1.27.2, with checksum-locked dev
tools and no external Go runtime dependency. Install Git hooks once at the product
root. Only root GitHub configuration is active; its owner-authored candidate guard
runs before checkout. The existing Core runner requires scoped execution admission. No public contributor code may execute on the maintainer account;
use isolated contributor CI before publishing. No hosted fallback is automatic.

The shared UI direction is documented in Core's `docs/ui/baseline.md`. Product
contracts and native capabilities need evidence at exact source revisions.
