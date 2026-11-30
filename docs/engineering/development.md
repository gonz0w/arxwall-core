# Development and verification

## Checkout and prerequisites

Clone the private `gonz0w/arxwall-core` product repository. Core is at the root;
Console and Conformance are separate modules in `console/` and `conformance/`. Read README, AGENTS, contributing rules and the
active milestone before editing. Install Python matching `.python-version`.

```sh
make tools go-toolchain
make -C console tools go-toolchain
make -C conformance tools go-toolchain
make hooks
make monorepo-source
make monorepo-full
```

The bootstrap downloads checksum-pinned tooling into `.tools/`; Python packages
use hash-locked binary wheels. Go uses the pinned toolchain with automatic
switching disabled and repository-local build/module caches. `go-check` checks
format/vet, builds the foundation smoke program and cross-builds it for OpenBSD
AMD64. It does not prove native firewall support. Add actual Go behavioral/race,
parser fuzz, contract and native gates with M1 implementation.

## Contribution and design lifecycle

Use short-lived branches, Conventional Commit subjects, SSH-signed commits and
matching author DCO sign-off. Leave PRs open for Cam to review and merge. A
proposed design is not a claim of implemented or validated behavior. The user
has authorized specification and development setup; routine implementation
choices do not require repetitive permission questions. Resolve genuinely open
security/runtime contracts before dependent implementation.

Research records sources and limits. ADRs select architecture. PRD defines user
outcomes, EDD defines implementation/authority/failure behavior, and TDD means
Test Design Document and maps requirements to acceptance evidence. Later milestone
packets precede those behaviors. Native changes use disposable VM networks only.

## Local CI

The combined root workflow uses the existing Core macOS ARM64 runner with
`self-hosted`, `macOS`, `ARM64`, `arxwall-local` labels. Full CI checks all three
components serially. Root configuration is the active workflow; nested workflows
are preserved reference source. See the [migration guide](repository-consolidation.md).

Existing execution holds apply. Do not use the legacy bulk runner manager to
start all three old repositories. A bounded admitted run uses only the existing
Core runner and must verify cleanup. This guide does not authorize installation,
registration, listener startup, automatic updates, retries or native execution.
Runner credentials/checkouts/logs remain in their original ignored private state;
do not move, copy into source or delete them during consolidation. An offline Mac
queues checks. There is no implicit hosted fallback or skipped required check.

Private-repo owner-authored PR branches are the initial trusted execution policy.
The workflow metadata gate precedes checkout and rejects other candidates. This
is not an OS sandbox: jobs run under the local account. Before publishing or
accepting external contributors, move execution to an isolated dedicated account
or disposable runner and redesign the trust policy; do not let public PR code run
on the maintainer's machine. Runner processes omit GitHub/AWS environment
credentials and the SSH agent socket; this does not isolate accessible host files.

The required checks are `repo-hygiene`, `pr-title` and `dco`. Main retains signed
history, linear squash merges, conversation resolution and immutable release tags.
The initial solo review policy requires deliberate maintainer merge, with zero
independent approvals until a distinct reviewer joins.

## First implementation tasks

Follow [M1](../milestones/M1/README.md): native command/privilege spike, collectors
and parsers, management contracts, CLI, Console and independent acceptance.
Record exact source pairs and native evidence. Do not install on the live appliance
or use real VPN secrets/configuration captures as fixtures.
