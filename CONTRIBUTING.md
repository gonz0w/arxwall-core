# Contributing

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
