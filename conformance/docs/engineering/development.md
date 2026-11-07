# Development

Canonical specification and M1 PRD/EDD/Test Design live in the sibling Core repo.
Read that packet and this repo's AGENTS/CONTRIBUTING before implementing behavior.

```sh
make tools go-toolchain hooks
make check lint test secrets go-check
```

The initial foundation pins Python 3.14.7 and Go 1.27.1, with checksum-locked dev
tools and no external Go runtime dependency. Core's `tools/local-runner.py` manages
all three private repository runners. Their owner-authored candidate guard runs
before checkout. No public contributor code may execute on the maintainer account;
use isolated contributor CI before publishing. No hosted fallback is automatic.

The shared UI direction is documented in Core's `docs/ui/baseline.md`. Product
contracts and native capabilities need evidence at exact source revisions.
