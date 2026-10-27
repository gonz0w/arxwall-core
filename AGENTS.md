# Agent instructions

Current execution boundary: follow PROJECT.md. All repository checks, hooks,
tests, builds, scanners, formatters and content/document validators run only on
an admitted appropriate BSD executor. Mac/Linux are limited to trusted source
coordination and read-only source review. Prior adoption exceptions are expired;
listed commands do not authorize their execution on this host.

Read the pinned [Agent Temper method](.agent-temper/METHOD.md),
[local project policy](PROJECT.md) and the selected owning work item first.
Apply the Codex routing profile selected in PROJECT.md. Product/platform rules below are local
extensions; the method does not choose them. Follow the existing work authority
and required gates. Recorded owner decisions persist across sessions.

1. Read README, CONTRIBUTING and the active milestone packet before editing.
2. OpenBSD is the runtime target; AMD64 7.9 is the initial qualification profile.
   Mac/Linux are limited to trusted source coordination and read-only source
   review under the current execution boundary. Cross-builds also require an
   admitted appropriate BSD executor and do not establish native support.
3. The user authorized specifications and development setup on 2026-10-08.
   Research/design proposals are not implemented behavior. Use M1 PRD/EDD/Test
   Design for observation work; later mutations need their scoped design/recovery
   tests. Preserve user authorization and ask only about genuinely open choices.
4. Prefer OpenBSD base facilities and Go standard library. New runtime libraries,
   third-party applications, policy feeds and mapping implementations need the
   dependency review and an ADR. No SPA/UI kit or Linux infrastructure by default.
5. Console/CLI use public management contracts. No native execution in HTTP or
   templates. Native helpers use fixed typed operations and validated callers.
6. M1 is read-only. Test native behavior only on disposable systems/networks.
   Never modify the live fiber gateway or existing NAS/compute services as a test.
7. Add meaningful behavioral/regression tests and native evidence for relevant
   changes. Follow requirement/test traceability; do not mirror trivial code.
8. On an admitted appropriate BSD executor, run make check lint test secrets
   go-check for foundation changes. Product
   milestones add appropriate Go race/fuzz/contract/native gates before claims.
9. Preserve status/freshness/gaps and versioned contracts. Missing is not zero;
   mock output, emulation and historical evidence do not prove current support.
10. Keep Conventional Commit subjects, verified SSH signatures on contributor
    commits and author DCO sign-offs. Canonical squash commits created by GitHub
    use GitHub's verified signature; preserve contributor and final-author DCO
    trailers. Required checks, PR review and branch protections remain mandatory.
    Do not silently downgrade signing. Every post-bootstrap change gets a PR.
11. Leave PRs open for maintainer review. Do not merge, publish repositories,
    deploy, enable system services or cut over the appliance without authorization.
12. Keep secrets, keys, production traffic/config dumps and private inventories
    out of source, fixtures, logs and PRs. Preserve licenses/provenance.
13. Follow the BSD Classic UI baseline: semantic HTML5, Go templates, project CSS,
    local pinned HTMX, keyboard/no-JS/light-dark and reduced-motion behavior.
14. The owner permits bounded read-only agent reviews under the local project
    policy. Bounded implementation delegation follows the later Codex selection in
    PROJECT.md; native execution retains its existing authority.
15. Use GitHub issues/project for live work. Inspect open PRs and unblocked Ready
    issues on continue; select the highest-priority coherent authorized action.
    Link design/requirements and actual evidence; keep issue labels, Project Status
    and PR references current. Merged components do not close phase acceptance.
    Follow docs/engineering/github-workflow.md: group related acceptance scenarios
    into one coherent deliverable and PR; inspect existing scope before creating
    children. Separate security/contract/ownership decisions when review needs it.

## Task context

Use the [local task context](docs/engineering/agent-tasks.md) for the compact shared
packet and repository command/path index. Existing instructions, required reviews
and source/native execution and acceptance gates remain authoritative.


## Codex routing

Apply the selected `.agent-temper/profiles/codex.md` through PROJECT.md. When
useful, assign bounded read-only inspection to `temper_workflow`, difficult
read-only analysis to `temper_analyst`, and separate final review to
`temper_reviewer`. Assign accepted bounded implementation to
`temper_implementer` with explicit nonoverlapping file ownership and only
authorized checks. The owner-approved selection in PROJECT.md records this
replacement of the earlier read-only-only delegation limit.
Supply the owning item, applicable policy, source, acceptance, inputs, boundaries
and checks. Follow recorded fallback/resource limits; the lead verifies evidence
and owns tracker writes and integration. No role may bypass existing execution,
review, access or consequential-action gates.

## Terra product role

Under the routing policy in PROJECT.md, assign accepted bounded product
documentation, visual inspection, explicitly authorized browser tasks and small
specified UI fixes to `temper_product`. Keep existing role assignments and all
local execution/risk/review limits. The lead may select the recorded Sol
implementer fallback explicitly; missing tools or authority remain blockers.
