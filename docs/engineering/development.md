# Development and verification

## Checkout and prerequisites

Clone Core, Console and Conformance as siblings. The current private repository
names are `gonz0w/arxwall-core`, `gonz0w/arxwall-console` and
`gonz0w/arxwall-conformance`. Read README, AGENTS, contributing rules and the
active milestone before editing. Install Python matching `.python-version`.

```sh
make tools go-toolchain hooks
make check lint test secrets go-check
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

All foundation checks run locally. GitHub uses dedicated macOS ARM64 runners with
`self-hosted`, `macOS`, `ARM64`, `arxwall-local` labels. Core contains the shared
runner manager for all three repositories:

```sh
python3 tools/local-runner.py install
python3 tools/local-runner.py start
python3 tools/local-runner.py status
# Stop after active jobs have finished.
python3 tools/local-runner.py stop
```

No system service/login item is installed. The runner archive is checksum-pinned;
short-lived registration credentials never print. Runner credentials/checkouts/logs
stay in ignored private `.tools/local-runners/`. An offline Mac queues checks.
There is no implicit hosted fallback or skipped required check.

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
