# GitHub development workflow

The [shared private project](https://github.com/users/gonz0w/projects/1) is the
live queue across Core, Console and Conformance. The
[roadmap index](../milestones/github-roadmap-index.md) links the phase gates and
repository milestones. Requirements, reviewed PRD/EDD/Test Designs, contracts,
ADRs and candidate-specific evidence remain authoritative in Git. Issues link
that material; they do not replace it or establish product support.

## Work and acceptance

Use one repository issue for one bounded outcome. Core owns policy, native
integration and contracts; Console owns unprivileged presentation; Conformance
owns independent public/native acceptance. Give each issue acceptance criteria,
requirement/design links, a milestone, work kind and priority. Use cross-repository
sub-issues for ownership and native blocked-by relationships for dependencies.
When picking up a feature-level backlog item, define a coherent deliverable that
can satisfy a useful group of acceptance criteria in one PR. Avoid duplicating
the same task across repositories.

### Consolidating deliverables

Before creating a child issue, inspect the existing issue's remaining criteria,
related work and open PRs. Keep related scenarios as checklist items in the same
issue: a test vector, denial variant, browser case or evidence update does not
normally need its own issue or PR. Prefer completing an existing bounded issue
over creating another child for a small part of its scope.

For example, request handling qualification can cover wrong callers, malformed
requests, descriptor pressure and concurrent requests together. Worker failure
qualification can cover stalls, noisy output, failed exits, malformed frames,
descendant cleanup and explicit recovery together. Include the implementation,
behavioral tests, relevant native/browser evidence and documentation needed to
review the complete deliverable. Multiple signed commits can share one PR.

Split work when a privilege boundary, public contract, dependency decision,
recovery policy, repository ownership or independently useful outcome needs its
own review. Also split when the combined change cannot be reviewed clearly;
describe the boundary and remaining acceptance rather than setting a PR-size
quota. Consolidation must preserve security scrutiny, requirement traceability
and each test's actual scope. A pending dependency or failed gate is not satisfied
by grouping it with passing work.

Broad acceptance gates may remain parents, with completed components and remaining
deliverables listed inside them. Before starting an increment, state which
criteria it will complete and which will remain. If research or a prerequisite
must be delivered separately, explain the dependency and bounded outcome. Do not
create a child for each scenario or count a merged prerequisite as phase progress.

Matching M0–M9 milestones are capability gates with no promised dates. Core's
phase gate coordinates all three repositories. Task percentages are accounting,
not security, native qualification or readiness to replace the live gateway.
Close a phase gate and matching milestones only after explicit maintainer review
of the complete advertised scope and evidence. A merged component PR cannot
close an overall native/browser/resource acceptance gate.

## Status and priority

| Project Status / issue label | Meaning |
|---|---|
| Backlog / `status:backlog` | Planned scope; may still need design and decomposition |
| Ready / `status:ready` | Bounded next action and acceptance are clear; dependencies for that action are cleared |
| In progress / `status:in-progress` | Implementation, research or qualification is actively underway |
| Review / `status:review` | Concrete PR or decision is awaiting review |
| Validation / `status:validation` | Relevant acceptance evidence is still required, even if implementation has merged |
| Done / `status:done` | This issue's criteria are met and evidence is linked; issue is closed |

Keep exactly one workflow label and the Project Status consistent when changing
state. Reopening a task also reopens its workflow state. Use `priority:P0` for
urgent security/release blockers, `priority:P1` for current milestone work, and
`priority:P2` for future planned work. Blocking is a dependency relationship,
not a second status. Project Phase groups matching repository milestones;
Priority mirrors the issue priority label. Built-in automation must not mark an
acceptance issue Done merely because a related PR merged. Newly filed work needs
triage and addition to the project; do not assume automatic import or label sync.

For a `continue` request, inspect open PRs and unblocked Ready issues first.
Choose the highest-priority coherent next action within the authorized scope;
read its design packet and applicable repository instructions. Later runtime
mutations and dependencies need their reviewed design and recovery/security
criteria. Independent design research can proceed while delivery gates remain
blocked. State the selected issue and keep progress/PR/evidence links current.

## Branch, review and evidence

Use a short-lived topic branch and Conventional Commit subjects. Sign every
commit and add its author DCO trailer with `git commit -S -s`; preserve contributor
and final-author sign-offs in canonical history. Every post-bootstrap source or
document change uses a PR. Link the owning issue with `Refs owner/repo#number`.
Use `Closes` only when merging that PR really satisfies every criterion of that
specific issue; broad acceptance gates normally use `Refs`. Cross-repository
work must name the repository, not an ambiguous bare issue number.

Run the required repository checks and identify actual candidate revisions.
Relevant product work adds its meaningful behavioral, race/fuzz/contract/native
or browser checks. Link receipts and record failed, skipped and remaining cases.
Portable checks and cross-builds never establish OpenBSD support. Historical
receipts remain attached to their named candidates rather than silently upgraded.

Agents leave PRs open for maintainer review. Publication, installation, live
services and appliance cutover require their existing deliberate authorization.
All native fixtures remain disposable and isolated from the live lab. Do not put
keys, private inventories, production captures or exploitable vulnerability
reports in ordinary issues; use the repository security reporting route.

## Keeping one queue

Update issue criteria when scope changes and explain the decision. Keep design
changes in reviewed Git history. Close scoped completed components with their
merged PRs/evidence; keep unfinished acceptance separate and open. Reconcile
Project Status, workflow labels, issue state and milestone state during triage.
Use a compact evidence table in parent issues: deliverable, issue/PR, tested
candidate receipt and remaining limits. Link the detailed evidence rather than
repeating full receipts after every merge. Preserve existing receipt files and
candidate qualifications; editing the live issue summary does not upgrade them.
Consolidate duplicate or superseded open issues only after moving every unfinished
criterion and dependency to a named destination and recording the relationship.
Do not close unfinished work merely to reduce the issue or PR count.
The Git roadmap explains capability sequencing; its index contains stable links,
not a second editable progress checklist.

This setup adds no Actions workflow, paid runner, external tracker or project
synchronization service. Existing repository CI remains separate from tracking.

## Portable method and local mapping

[PROJECT.md](../../PROJECT.md) composes the pinned
[Agent Temper core](../../.agent-temper/METHOD.md) with this local workflow.
PROJECT selects Codex routing; the GitHub profile remains inactive. Keep the
existing status/priority/phase mapping,
manual Project synchronization and native parent/blocker relationships. Imported
example labels never rename local states or create a second queue. Record missing
policy questions in the owning issue and persist the owner's answer in project
policy or its canonical decision record before dependent work.
