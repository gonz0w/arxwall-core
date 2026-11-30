# Contributing

Follow the canonical [execution policy](docs/policy/execution.md#current-execution-boundary)
when selecting check hosts, affected target-OS coverage and required gates.

Use the pinned [method](.agent-temper/METHOD.md) with
[local project policy](PROJECT.md) and the existing workflow below. Its bounded
work, persistent decisions and reader-oriented documentation requirements apply
alongside local contracts; PROJECT selects Codex routing. GitHub and strict-test-first
profiles remain inactive; no new tracker is activated.

Read README, AGENTS and the current milestone PRD/EDD/Test Design before coding.
Use short-lived branches and Conventional Commit subjects. Sign commits and add
an author DCO trailer with `git commit -S -s`. Preserve sign-offs in squash history.
Open a coherent PR explaining behavior, evidence, security, compatibility and
recovery consequences. Agents leave PRs open for maintainer review and merge.

Run `make tools go-toolchain hooks`, then `make check lint test secrets go-check`.
Foundation tests use disposable Git fixtures. Product behavior needs meaningful
unit/component/contract/native tests and milestone evidence. Native tests never
use the live gateway or production storage/compute resources.

New dependencies require an explicit decision. Do not submit keys, credentials,
production packet/configuration captures or unredacted diagnostics. Use public
synthetic fixtures and preserve copied source licenses/notices.

Design documents move from proposed to reviewed/accepted through an identified
maintainer decision/PR. Implementation and native validation statuses remain
separate. Do not describe a draft or cross-build as a supported firewall feature.

Use the [GitHub development workflow](https://github.com/gonz0w/arxwall-core/blob/main/docs/engineering/github-workflow.md) and
[shared project](https://github.com/users/gonz0w/projects/1) for live issue,
priority, dependency and milestone tracking. Start with a bounded issue and link
its reviewed design and acceptance criteria in the PR. Keep issue state, workflow
label and Project Status consistent; merging a component does not close a broader
acceptance gate.

## Combined repository checks

Read the [migration guide](../docs/engineering/repository-consolidation.md) for component directories and the all-component
source, precommit and full gates. Install hooks once from the product root.
A component-only command is focused evidence, not the product's full CI pass.
Native and operational acceptance, source execution holds, signing, author DCO
and required review are unchanged.
