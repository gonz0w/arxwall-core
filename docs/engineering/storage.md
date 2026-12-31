# Bounded development output

The reviewed Agent Temper storage guard at revision
`1c9e9fb7e5e1152691dbc669d5f7222a7c0c377d` is copied into
`tools/storage_guard.py` under BSD-3-Clause, separately from the pinned method
bundle. No bundle inventory, execution authority or CI admission is changed.

## Prepared enforcement paths

The root cache attachment helper checks the complete product cache namespace,
including all component profiles, before attachment and existing-link reuse.
Aervium also counts its preserved legacy Core namespace when present. Defaults
are 20 GB allocated cache output and 2 GB additional peak, in decimal bytes.
The free-space reserve after that peak is 10% of filesystem capacity capped at
200 GB: 200 GB on a 2 TB host, 4 GB on a 40 GB BSD guest. The root Go wrapper also preflights its
resolved local cache before invoking Go. These snapshots do not reserve space;
concurrent jobs need combined peak accounting. They do not bound every external
VM, native command, nested direct invocation or arbitrary script.

Root `make check` rejects oversized and disk/media blobs in the current Git tree
and index. This covers nested component files in the combined Git repository.
The default blob cap is 10 MiB; genuine assets need an exact reviewed exception,
not a wildcard. Existing history is not rewritten or checked. The guard checks
committed/staged bytes, not unstaged files. Root hook/CI reaches the source target
through existing aggregate recipes, once this changed source is admitted.

## Retention and cleanup

Keep source, necessary small reproducers and compact text command/result evidence.
Use canonical verified OS inputs and protect surviving VM backing dependencies.
Run-owned temporary outputs should be cleaned after success, failure and
interruption only when expressly disposable and no longer needed for diagnosis.
Do not purge cache roots: they can contain pinned tools, unique source or required
evidence. No automatic retrospective deletion is added. Preserve active work,
release/recovery holds and unfinished failures. Exceeding capacity stops new
output rather than deleting protected data.

Include external task directories, downloaded inputs and runner caches in each
work item's finite budget. At handoff record retained purpose and bytes, host
free space and cleanup trigger. Images need an explicitly reviewed higher budget,
not an environment-variable bypass. Shared blocks may be overcounted; allocation
is conservative and does not equal reclaimable space.

## Acceptance boundary

This source change does not activate a private permit, runner or product build.
Current exact-source admission, full combined required gates and native holds
remain. Tiny source fixtures do not establish live enforcement or platform
qualification. Existing cleanup traps keep their own contracts; this change adds
capacity and Git guards, not a new background cleaner.

## Retain test logs

Under [the owner's bounded decision](https://github.com/gonz0w/arxwall-core/issues/199),
[the test runner](../../tools/run_retained.py) applies the
[log limits](../../retention.toml) before each selected command. It uses
Python 3.11+ on a local POSIX filesystem, the existing storage guard and
`tools/retention.py` from Agent Temper
`d1386e39e68af5f192d9fe94371d391e45648ef2`
under the retained [BSD license](../../.agent-temper/LICENSE).

Each component's Make targets for Python tests and Go unit, race and fuzz
checks use distinct suite names, including each fuzz case. Core also captures
the recovery model. The full aggregate still runs the original three module
gates. Separate native VM probes, direct script calls, tool bootstrapping,
builds and cross-compiled test binaries remain under their own controls.

Keep the last two completed results per suite, host platform and
architecture across checkouts for the same account. Inside
`$HOME/.temper-test-logs-v1/arxwall-core`, each group has a private
directory with a compact `cycles.json` report and individual logs. A failure
counts as completed and stays on hold. Interrupted runs stay on hold without
advancing the window. After each result the runner previews eligible logs
and removes only verified, newly managed, unheld logs outside the window.
It prints a receipt with the retired IDs and measured bytes.

The 512 MiB aggregate budget, 64 MiB peak estimate and 1 GiB free-space
reserve apply to the new logs. Keep the existing capacity checks for other
outputs and account for concurrent peaks separately. The runner forwards
both streams and keeps combined output up to the peak. Excess output marks
the log truncated and held. The command can still finish cleanup. Its
failure status is preserved. A runner error or truncation after a successful
command returns 125. Keep secrets out of output. Record the exact build and
command separately when a base commit alone cannot identify changed inputs.

Use a persistent private home. Stop on contention, insufficient space or
ledger drift. Signal the existing process group on cancellation and preserve
incomplete stores for authorized recovery. Inspect a group from the root
with `python3 -B tools/retention.py inspect "$STORE"`. Before another run,
record any additional protection using `retention.set_hold` with the store,
cycle ID, decision and reason. Only an authorized owner may release a hold.
Preserve existing worktrees, Git history, OS media, caches, backing disks
and required evidence. Existing execution and publication holds still apply.

Check wiring with the disposable Make fixtures and runner tests in
`tools/tests/test_make_retention.py` and `tools/tests/test_run_retained.py`.
Verify each real entry point under its required gate before reporting
operational acceptance. Recheck after an entry point or dependency changes.

Before the first two-cycle run on a bound three-cycle store, coordinate
all checkouts and stop new admissions for that suite. With owner approval
and an idle group, run `python3 -B tools/run_retained.py --migrate SUITE`
with the exact suite name under its normal account. Keep the printed receipt.
This verifies limits, log contents, group and ledger under lock, rebinds
the window, then retires only expired unheld logs against a matching plan.
Keep compact reports and diagnostic holds. A repeat checks the current
state again. Stop on refusal, partial removal or an unexpected writer.
Do not edit the ledger, switch stores to avoid a refusal or run an older
three-cycle wrapper against a migrated group. Roll back unrelated changes
separately. Retired log detail cannot be restored from a digest.

### Existing private CI store

Stop new admissions and confirm the runner is offline and the suite is idle.
Use the owner's normal account and unchanged home. The selector accepts only
the project's existing private CI store under the OS account home. It cannot
select a caller-supplied path or create a missing store.

1. Run `python3 -B tools/run_retained.py --preview-ci SUITE` for the exact suite.
   Compare the policy, eligible IDs and holds with the authorized transition.
2. Apply only that preview with `python3 -B tools/run_retained.py --migrate-ci SUITE PLAN`.
   Use its plan digest. Preserve the receipt and verify every report and hold.

Stop on drift or partial retirement. Reconcile the actual state and obtain
a fresh preview before any further action. The ordinary suite command and
development migration stay unchanged.
