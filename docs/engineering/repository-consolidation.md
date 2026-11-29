# Arxwall repository consolidation

Owning work: [Core issue #120](https://github.com/gonz0w/arxwall-core/issues/120).
The [repository decision](../adr/0028-product-repository.md) defines the boundary.
This record describes source preparation, not completed CI or native acceptance.

## Exact imported sources

- Core remains at the root from `gonz0w/arxwall-core` commit
  `802bbd1d2ff0e83a201bea6a0f476cf46d2036bb`.
- `console/` imports `gonz0w/arxwall-console` commit
  `4d59297df7615a3bc036b42757fbeba8f75dee2a`.
- `conformance/` imports `gonz0w/arxwall-conformance` commit
  `dc4eda35b724fc0df462a504b2c60387540dab22`.

The initial mechanical import has Git tree
`3b8b48be9fc70fc22b8364178f1201598cfe1f54`: 1,108 tracked source paths preserve
original blob IDs and file modes. The [complete source map](consolidation-sources.json)
records each path, blob and mode. Subsequent orchestration and reader-documentation
adaptations are separate changes from that mapping. Original module identities,
Go 1.27.1 pins, licenses, provenance and historical evidence are retained.

The source repositories retain their original commit graphs, PR discussions and
historical links. Local Git bundles preserve pre-fetch local refs and fresh remote
refs separately. Twenty-two present registered worktrees were inventoried, five
with dirty changes; 63 untracked files and staged/unstaged patches were preserved
outside the candidate. Twelve registered paths were already absent. Their missing
working files cannot be claimed recovered; reachable Git objects are retained.
Ignored caches, VM state and credentials were not copied into the repository.
These local backups are recovery aids, not a durable-archive or deletion claim.

## Active commands

Run from the product repository root, using already admitted pinned tools:

```sh
make monorepo-source
make monorepo-precommit
make monorepo-full
```

The source gate covers check, lint and secret scans for all three components.
Precommit covers all three source/secret checks. Full verification preserves each
component's foundation, Go, race, fuzz and cross-build requirements. Execution
still follows [policy](../policy/execution.md); a stored command grants no host,
runner, tool-download or native allowance. Component commands remain available
with `make -C console ...` and `make -C conformance ...`.

Install the Git hooks once from the product root. Component hook targets must
not select a component-relative hook directory for the shared Git repository.
Root `go ./...` alone does not cover the two nested modules. Root GitHub workflow,
CODEOWNERS, Dependabot and templates govern the product; preserved nested `.github`
files are inactive reference content. The old finite hosted bootstrap cannot be
reused to qualify the combined repository.

## Preserved held work

Do not merge or silently port these candidates during consolidation:

- Core [#90](https://github.com/gonz0w/arxwall-core/pull/90), Console
  [#35](https://github.com/gonz0w/arxwall-console/pull/35), and Conformance
  [#102](https://github.com/gonz0w/arxwall-conformance/pull/102): coordinated
  Go 1.27.2 update with remaining native/security acceptance.
- Core [#104](https://github.com/gonz0w/arxwall-core/pull/104): guardian work,
  plus [#102](https://github.com/gonz0w/arxwall-core/pull/102) logging semantics.
- Dependency updates Core [#119](https://github.com/gonz0w/arxwall-core/pull/119),
  Console [#51](https://github.com/gonz0w/arxwall-console/pull/51), Conformance
  [#118](https://github.com/gonz0w/arxwall-conformance/pull/118).
- Local guardian recovery, Console HTTPS and policy/README drafts remain with
  their original owners. Their preservation does not admit execution or import.

## Cutover and removal gates

Keep unrelated product work paused while issue #120 is active. Before calling
source integration complete, verify separate review, signed/DCO source, required
exact-head CI, protected merge and post-merge main checks. No bypass is selected.
Migrate eligible open issues only with original identity, comments, labels,
relationships, project placement and important links checked at the destination.
PRs and closed historical records do not transfer with issues.

Before recommending removal of an old directory or repository, verify recovery
from a durable backup, all local/unpublished work dispositions, original commit
and PR availability, transferred issue links, tooling/runner/VM path dependencies,
and any affected native qualification. Do not equate source merge with that
cleanup decision. Original repositories, directories, runner state and native
fixtures remain intact; the owner decides any later archive or deletion.
