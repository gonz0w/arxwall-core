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
