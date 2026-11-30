# PF and traffic integration qualification

Date: 2026-10-09. Scoped component qualification; full M1 remains open.
Related: [receipt](console-integration-2026-10-09.json),
[PF decision](../../adr/0002-pf-observation-views.md),
[traffic decision](../../adr/0003-traffic-history.md).

Console PR #4 conflicted after traffic PR #5 merged into main. The signed repair
merges main `0c88b203167cea74aaec10a1b5e3864f46b6477f` into the existing PF branch without
rewriting contributor commits. Combined candidate:
`1ee9a863289de22c9f1c3c0d75cd6e60a7be17e5`. Core:
`7e4a38dca3818401aed6cb321d991033c1ad2ba7`. Native pure-Go Console binary SHA-256:
`1769038e31bcf00b94f4d69f4aac19eb0c7f28f0d787374fc6a7417811e96cca`.

The repair preserves both independent public consumers and generation/error
semantics, PF Overview/System/Access views, traffic charts/exact-value tables,
both fixture provenance sets, all four fuzz targets, and the stricter mandatory
native assertion/isolation gates. Native staging and source closure include both
PF and history vectors. The startup guide now describes delivered traffic views.

Required foundation gates and sixteen Python regressions passed, along with
normal/pure-Go tests, host race and OpenBSD cross-build. All four five-second
host fuzz runs passed; mutation counts are in the receipt. All eight existing
independent portable Core/CLI/Console composition checks passed.

All eight native component groups passed on the disposable OpenBSD 7.9 AMD64
profile, with 48 required top-level test outcomes and 6 fuzz seed runners.
The receipt pins sources, executable hashes, assertion names and VM profile.
Bootstrap-key rejection, unchanged observation snapshots, VM teardown and base
image verification passed. Qualified source hashes were rechecked before saving
this documentation; no runtime input changed. No persistent product service or
live gateway/NAS/compute configuration was changed.

PF/history component inputs remain explicitly synthetic. Native inventory-to-
browser/chart, independent history conformance, full forwarding, accessibility
and hardware acceptance remain open. No additional manual browser qualification
is claimed for the repair; prior PF/traffic receipts retain their exact candidates
and scopes. Public evidence omits credentials, native inventories and raw outputs.
