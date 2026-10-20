# P-R01/1 bounded policy intent change review

Status: Scoped source design under the maintainer's authorized product development,
2026-10-20. Independent exact-design/vector review is required before implementation.
No runtime adoption. Refs Core #46; POLICY-04, P-CANON and C-CONSUMER. Read
[policy v1](../../contracts/policy-v1.md), [change plans v1](../../contracts/change-plans-v1.md),
the [M2 PRD](PRD.md), [EDD](EDD.md) and [Test Design](TDD.md).

## Requirements

An operator-facing adapter can inspect every declared intent change between two
validated policy Candidates: complete object additions, removals, replacements,
ordered access-rule position changes and management-path changes. Stable IDs,
display text, disabled rules, logging intent, translation tuples and references
must survive. Replacing an ID is a removal plus addition, never guessed identity.
Do not omit an order-only change merely because the rule's fields are unchanged.

The review describes supplied policy intent, not effective access/exposure,
observed topology, current authority, activation safety or an exactly-current
runtime no-op. Dependency changes can alter behavior without changing referring
rule objects. This is a complete structured object/position diff, not a traffic
equivalence or reachability analyzer. Show service/zone/translation changes in
their own groups rather than inventing effective effects.

Every valid Candidate pair remains inspectable, including disabled and
log=bounded intent which a PF lowerer may refuse. Comparison adds no parser,
endpoint, plan, native validation, logging policy or authority. Existing compiler
profiles and emitted PF bytes remain unchanged. Stock PF remains the baseline;
deferred PF/platform #97 is not touched or a prerequisite.

## Engineering design

Add internal/policy.PreviewPolicyChange(base,candidate *Candidate), returning
an immutable *PolicyChangeReview or a fixed error and nil. Nil/zero candidates
return ErrInput. Inputs must already be privately constructed by ParseCandidate;
decode their bounded canonical bytes using the existing strict decoder, with no
alternate permissive candidate construction. Retain no mutable maps/input aliases.

PolicyChangeReview provides detached Export() bytes plus BaseRevision() and
CandidateRevision(). Nil/zero reviews return nil Export and empty revisions.
Revisions retain P-M01's unchanged meaning; no review digest or apply token exists.
The result has no usable plan ID, authority tuple, safe/allow boolean or callback.

The private review is compact restricted-JCS JSON without a trailing newline,
with exactly version (integer 1), base_revision, candidate_revision, zones,
services, rules, translations and management_path. This is not a public schema,
policy import, rendered PF diff or complete plan response.

zones/services/translations are arrays of changed entries sorted bytewise by ID.
Every entry has exactly id, before, after. before/after is the complete original
object or JSON null for absence, with at least one side present. Same-ID changes
emit one full replacement. Unchanged objects are absent. Each snapshot retains
all original fields, including ID and display text. Compare decoded values with
their exact canonical types; do not treat two different IDs as one object.

rules has entries sorted by ID with exactly id, before, after, before_index,
after_index. Emit an entry when content OR position differs. Positions are
zero-based unsigned integers in the respective complete ordered rule array;
an absent side has null position and null snapshot. A present side has its
complete rule snapshot and exact position, including for an unchanged rule
shifted by another insertion/removal. No sorting or priority repair of rules.

management_path is JSON null when identical; otherwise it has exactly before
and after containing both complete ManagementPath objects. It never guesses a
trusted verifier, native path or available confirmation. version/profile are
fixed by P-M01 and therefore cannot differ between accepted Candidates.

Extend the trusted encoder to emit nil as JSON null. This must not broaden the
strict candidate decoder, which continues rejecting every input null. Canonical
snapshot values remain nested JSON, never JSON strings or trusted HTML. Preserve
Unicode/escaping exactly as P-M01; future presentation must escape untrusted text.

Keep the existing 256-KiB input and all P-M01 object bounds. At most 1824 objects
occur across both inputs: 32 zones, 512 services, 1024 rules and 256 translations.
Before building changes, compute a checked conservative output bound:

    512 + len(base canonical bytes) + len(candidate canonical bytes)
        + 160 * total object count across both inputs

Each input object snapshot is emitted at most once. Its existing canonical bytes
are covered by its input length. Per-entry 160 bytes cover repeated ID (at most
32 bytes), entry keys/separators and two rule positions (at most 511 or null).
The fixed 512 covers the root, two 71-byte revisions and management-path wrapper;
both management snapshots are already in the input lengths. Conservatively count
unchanged objects too. Actual valid pairs have a preflight at most 816640 bytes.
Reject negative/overflowed helper counts or more than 1824 objects. Refuse a
bound above 1 MiB with ErrChangeReviewLimit and nil, then recheck actual encoded
length against both the bound and 1 MiB before return. No truncation or partial
review. These are source bounds, not measured peak RSS or native capacity.

ErrChangeReviewLimit is fixed public text containing no submitted content.
No source I/O, child, socket, clock, storage, native observation, plan/job,
activation/confirmation/recovery or credential code belongs to this component.
Concurrent reads of candidates and review exports remain safe.

## Test Design and evidence boundary

Before Go implementation, an independent reviewer authors a retained Python
reference oracle and literal supplied candidates, both revisions, exact expected
review bytes/hash/length and per-group counts. It must not import/invoke Go
product code. Freeze design and vectors in a signed/DCO source commit first.

Cover no-op and set permutations; independent display/Unicode/name/field changes;
complete zone/service/rule/SNAT/publication changes; disabled/logging intent;
management family/source/address/port changes; same-ID replacements and changed
IDs; reorder-only rules and shifts caused by insertion/removal; IPv4/IPv6 and
maximum valid large catalogs/disjoint IDs. Retain literal zero positions and null
absence separately. Expected bytes must come from the independent oracle.

Use a separate test decoder to replay every changed full snapshot/position over
the old policy and reconstruct the candidate exactly, including unchanged rows
and ordered rule positions. This detects missing changes, duplicate entries,
truncated snapshots, hidden order changes and misleading no-op reviews. Test
nil/zero values, detached input/output bytes, concurrent reads and unchanged
input revisions. Replay existing independent P-M01/F-S01/F-P01 valid candidates
without changing their literal files or PF bytes.

Test exact/cap+1/negative/overflow preflight helpers; label synthetic bounds
unreachable through public Candidate construction. Actual large candidates must
pass ParseCandidate first. A separate three-second single-worker fuzz target
parses bounded candidate pairs, verifies stable exact revisions and detached
exports and independently replays the complete result. No process/native fixture
is required for this component.

After source review, run clean identified candidate repository gates, focused
staticcheck/advisory/race and separate bounded model/filter/SNAT/publication/change
fuzz checks through the owned portable launcher. Keep exact source/tree/base,
tool hashes, commands, logs, owned terminal evidence and failures. Verify signed
contributor commits, author DCO and fresh exact-head/base normal remote gates
before an authorized merge; audit canonical tree/signature/DCO afterwards.

Keep Core #46/M2 open: native compiler/traffic/resource/exposure qualification,
bounded logging design and Core #45 guardian/verifier/storage/activation/recovery
remain separate. Existing Go1.27.2 drafts90/35/102 and their unrun native gates
are unchanged. No native campaign, deployment or live network change is made.
