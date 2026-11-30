# Agent instructions

Follow the canonical [execution policy](docs/policy/execution.md#current-execution-boundary)
for portable host checks, target-OS work and unchanged integration gates.

Read the pinned [Agent Temper method](.agent-temper/METHOD.md#start-here),
[local reading route](PROJECT.md#stage-specific-guidance),
and the selected owning work item first.
For interface or associated help work, read the [UI and UX guidance](PROJECT.md#ui-and-ux-guidance).
Apply the Codex routing profile through policy.toml under PROJECT.md. Product/platform rules below are local
extensions; the method does not choose them. Follow the existing work authority
and required gates. Recorded owner decisions persist across sessions.

1. Read README, CONTRIBUTING and the active milestone packet before editing.
2. OpenBSD is the runtime target; AMD64 7.9 is the initial qualification profile.
   Follow the selected execution policy for check hosts and affected target-OS
   coverage. Cross-builds do not establish native support.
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
8. Run make check lint test secrets go-check under the selected execution
   policy for foundation changes. Product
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

Read the canonical [routing policy](docs/policy/model-routing.md), including
assignment boundaries, review separation, fallback and resource limits.

## Terra product role

Read the canonical [routing policy](docs/policy/model-routing.md), including
assignment boundaries, review separation, fallback and resource limits.

## Bounded delivery and discoveries

Follow the pinned [workflow](.agent-temper/docs/reference/workflow.md) and
[verification stopping rules](.agent-temper/docs/reference/verification.md#bound-attempts-and-stop)
with this project's selected local policies. Name the selected issues, bounded
outcome, exclusions, lead and integration acceptance in the owning work record.
Related issues may share one coherent delivery; new findings do not join it
automatically. Repair current acceptance, link genuine blockers and return
unrelated bugs or optimizations for milestone prioritization.

Respect the recorded local priority authority, WIP and execution limits; otherwise
use the workflow defaults. Recheck ownership and remaining acceptance on resumption.
Finish an accepted batch before pulling optional work. At an attempt limit or
repeated unexplained failure, preserve evidence and checkpoint/replan rather than
renewing the attempt or broadening scope. Required checks and action authority
remain binding. Preserve current branches/work and record any WIP transition;
no historical exception, new executor, role or permission is activated here.

## Product repository scope

This is the combined Arxwall repository: Core is at the root, with separate
[Console](console/AGENTS.md) and [Conformance](conformance/AGENTS.md) modules.
Read the component policy before affected work. Use the all-component gates in
the [migration guide](docs/engineering/repository-consolidation.md); root Go
checks alone do not cover the nested modules. Existing execution holds remain.

## Storage discipline

Follow [bounded development output](docs/engineering/storage.md). Account for
external run output as well as component caches. Keep source and compact useful
evidence, not unbounded per-run copies. Preserve cleanup and execution holds.
