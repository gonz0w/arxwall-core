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

Use the [GitHub development workflow](docs/engineering/github-workflow.md) and
[shared project](https://github.com/users/gonz0w/projects/1) for live issue,
priority, dependency and milestone tracking. Start with a bounded issue and link
its reviewed design and acceptance criteria in the PR. Keep issue state, workflow
label and Project Status consistent; merging a component does not close a broader
acceptance gate.

## Combined repository checks

Read the [migration guide](docs/engineering/repository-consolidation.md) for component directories and the all-component
source, precommit and full gates. Install hooks once from the product root.
A component-only command is focused evidence, not the product's full CI pass.
Native and operational acceptance, source execution holds, signing, author DCO
and required review are unchanged.

## Verification efficiency

Apply the [Suite verification profile](https://github.com/gonz0w/suite-standards/blob/90660522fc0bb07fb9ede04d999cae2527830541/docs/verification-efficiency.md)
to development here. Agent Temper owns workflow and evidence retention.
Time one already permitted `make check` from the root when investigating cost.
Record revision, host, elapsed time, cache state and outcome in the PR.

Review `tools/pins.json` and `tools/go-artifacts.json` separately at the
root and under `console/` and `conformance/`. The root Go bootstrap marker
does not verify installed files. Never infer component coverage from root checks.
Compare ordered firewall policy output after a referenced object changes.
Keep native firewall validation and Go patch reconciliation separate.

Review `tools/pins.json` for checker archives and `tools/requirements-ci.txt` for
the development Python dependencies. This profile enables no new cross-checkout reuse.
Archive pins alone lack independent proof of the installed files. Reject
a changed executable or supporting file even with an unchanged marker.
Before reuse require a protected, independently verified tree or rebuild
privately from verified inputs. Keep writable state private. Defer shared
storage until ownership, byte limits, expiry and cleanup are defined.
For Go scans require the exact official snapshot retrieved or revalidated
within 24 hours and meeting stricter local event cutoffs. A local read
never extends freshness. Leave the gate unmet if freshness is unknown.

Use `make check` for root feedback, `make monorepo-source` across all three
components and preserve `make monorepo-full` and component native gates.
Adopt no additional selector. Unknown scope, policy or dependency changes
require the full applicable gates. A hold leaves the gate outstanding.
Check available host capacity before heavy work and wait if uncertain.
Keep the current implementation unless a like-for-like comparison shows
a useful gain with unchanged behavior and a tested fallback.
