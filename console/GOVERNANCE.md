# Governance

Cam (@gonz0w) is the initial maintainer. The project intends a public BSD-3-Clause
release; current private development does not imply a supported appliance.

Every post-bootstrap change uses a PR, passing required checks, signed canonical
history, DCO sign-off and resolved conversations. The solo phase uses deliberate
maintainer review/merge and zero independent approving reviews. Agents do not
merge. Add independent approval and CODEOWNERS review when a distinct reviewer
joins. Main cannot be deleted/force-pushed; release tags are immutable.

Architecture decisions identify their status and acceptance evidence. Public
publication and production migration are separate explicit decisions. Before
publication, establish isolated contributor CI and private vulnerability reporting.

The [Agent Temper composition](PROJECT.md) records persistent development
choices and the owner's permission for bounded read-only agent reviews. Existing
maintainer merge and consequential-action gates remain. Resolve missing or
conflicting policy through owner Q&A and save the answer before affected work.
