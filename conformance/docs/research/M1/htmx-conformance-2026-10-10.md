# Independent manual reload composition evidence

Date: 2026-10-10. Status: Scoped native qualification; full M1 remains open.
Related: [Test Design](../../testing/M1-read-composition.md),
[sanitized receipt](htmx-conformance-2026-10-10.json).

The signed/DCO candidates are Core `7e4a38dca3818401aed6cb321d991033c1ad2ba7`,
Console `f0f24df3721cc44ce86368a6357149cdc29906b5`, and Conformance
`cf344dbbbf3cce25f9a2411820c4fa5d21591e05`. Runtime/test/asset/provenance
inputs were selected from clean candidates and rechecked after qualification.
Documentation follows separately without changing qualified inputs. Console
includes the canonical history-selector encoding bound found by CI fuzzing;
these results supersede the earlier local run at its pre-correction candidate.

Go 1.27.1, Python 3.14.7, host darwin/arm64; native OpenBSD 7.9 AMD64,
QEMU 11.1.1 TCG, four CPUs and 4096 MiB. Core/CLI and helper CGo fixtures compile
inside the guest against base libc; Console/checker are checksummed pure-Go
consumers executed there. No host mounts or guest egress are available. Asset,
license and pin hashes are included in Console's expanded source closure. The
Console executable hash agrees with its separate 58-assertion native component
qualification.

All fifteen mandatory ordinary composition checks and seven PF composition checks
pass, alongside 18 mandatory independent component/fuzz seed runners and
separate controller authority refusals. Existing API/CLI/fact/freshness/history/PF
oracles remain active. The reviewed script pair is accepted only in the head with
the fixed upstream HTMX SRI; duplicate, remote, altered-integrity, inline, mixed-case
and misplaced scripts are refused. Changing a displayed rate still fails the
independent exact-value/coordinate oracle even with the permitted scripts.

For enhanced Console pages the selected interface, counter and route requests are
repeated as authenticated workspace fragments. The checker independently checks
selection, fact parity, the fixed fragment marker and absence of shell/scripts.
All seven synthetic history vectors additionally pass through the compiled
Console fragment path with exact table/interval parity and one backend operation
per request. This remains an HTTP consumer; it does not execute HTMX or establish
keyboard, browser SameSite, accessibility, dark/light or reduced-motion behavior.
Console's receipt records its scoped synthetic browser-engine review separately.

Required foundation/lint/secrets, fifteen Python regressions, normal/pure-Go
Go suites, race and cross-builds pass. Host bounded fuzz exercised 78,632 envelope,
15 history/HTML and 296,796 PF mutations. The low history mutation count is stated
as observed and is not a broad campaign. All thirteen portable composition checks
also pass using owned temporary Core/CLI/Console processes.

VM bootstrap-key rejection, configuration/PF/forwarding/service snapshots, route
topology, teardown and unchanged base image pass. Native PF checks preserve their
independent fixed pfctl oracle, helper authority/descriptor denials, stale-fact
outage/recovery and generation expiry assertions. The launcher/helper are disposable
test entries, not a packaged product service. Private outputs and diagnostics
remain ignored; public evidence contains only selected hashes, assertion names
and comparison outcomes. No live gateway, NAS/compute services or persistent
product service were changed.

This closes the paired HTTP compatibility and fragment-composition checkpoint.
Full M1 remains open for rule counters/base-service health, complete privilege
packaging, forwarding during failures, stress/resource/hardware budgets and the
full browser/manual acceptance matrix. Merge the matching Console PR first to
reproduce the paired native target's asset/source closure.
