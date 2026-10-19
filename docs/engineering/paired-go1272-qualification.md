# Paired Go 1.27.2 qualification packet

Status: **Plan and portable evidence only; native execution NOT AUTHORIZED here.**
Date: 2026-10-19. Refs Core #89/#43/#2, Console #15/#17 and Conformance #18/#2.
Read the [M1 packet](../milestones/M1/README.md) and
[development startup boundary](development-startup.md).

## Freeze the actual three candidates

| Repository / draft PR | Contributor head | Tree |
|---|---|---|
| Core #90 | `70282feb7cb5c286c9866e8d015204731e668649` | `96f108c6c67c58dfd83e366a8a567eb78d212dd0` |
| Console #35 | `3f80f61911cf18a06996df099599786763956abc` | `c1ba88ad607df439145f47413215474fe74470aa` |
| Conformance #102 | `8b782b47d33e8a4eaf0817f34112e21e52d3ccb5` | `9cfe06654b896b01f525acee80641a42b4cc0b99` |

These are the exact existing signed candidates, not moving branch names. Read
back PR heads/draft state before a run; verify trusted signatures and author DCO,
all three source manifests before/after, actual compiler `go1.27.2` and selected
input bytes. A changed head/tree/toolchain invalidates this pairing and requires
an updated packet/review. Core main's later HTTPS/JSON architecture documentation
is not silently spliced into the existing Core candidate. Rebase/merge changes
must be reviewed and qualified as new candidates.

All three existing draft descriptions already retain portable foundation,
ordinary/race/fuzz/cross-build and scoped scanner results. Those runs are not
repeated merely to make a new receipt. The two new useful portable checks are
the previously unrun **paired local composition** and the current CSP fixture's
Node boundary/pin/capture checks. No change to CSP or product source is presumed.

## Portable work available on this Mac

Export each exact candidate to isolated sibling source directories. Reuse the
already pinned compiler through an ignored adapter with offline module/toolchain
settings, two workers and private HOME/cache/temp directories. Build only the
host Core/CLI/Console plus independent `arxwall-check` and `arxwall-named-check`.
Do not run Conformance's aggregate build target merely for these checks: it also
cross-builds unrelated native probes. Use `-trimpath -buildvcs=false`, bind every
binary hash to its source manifest, then run the existing checker commands:

```sh
arxwall-check --disposable --core ABS_CORE --control ABS_CTL --console ABS_CONSOLE
arxwall-named-check --disposable --core ABS_CORE --control ABS_CTL --console ABS_CONSOLE
```

The absolute regular executables must be the newly built owned files. Each
checker has its existing internal budgets, wrapped by a 120-second owned process
deadline, with exact child reap/listener closure and unchanged source checks.
Use only their newly generated disposable local credentials; do not read a live
token or inherited credential directory. Report fixed check IDs/counts and hashes.
Portable unsupported native inventory stays missing; no host fact is invented.

The existing chart fixture is synthetic and independent of those products. Run
its three Node standard-library tests with the retained hash-pinned local assets:

```sh
ARXWALL_CHART_ASSETS=ABS_PINNED_ASSETS node --test tools/chart-csp-spike/server.test.cjs
```

Use a 60-second owned deadline and private temp root; record Node/version/source/
pin/log hashes and actual teardown. This verifies route/header/first-capture
ordering, strict unchanged CSP, tampered/symlink asset refusal and bounded
overflow/open-shadow capture. It does not execute a browser or resolve an actual
style violation. Any source correction follows only from a reproduced failure.

Browser surface inventory on this turn returned **zero browsers and zero apps**.
Therefore real Safari/Firefox/standalone Chromium tests are unavailable through
the connected automation surface. Do not install a browser, change its security
settings or call an in-app UA a standalone binary to fill this gap.

## Observed portable results — 2026-10-19

The [bounded receipt](../research/M1/paired-go1272-portable-2026-10-19.json)
records the exact trio above. All five host binaries were built with the verified
Go 1.27.2 compiler, CGo disabled, offline modules, two workers and private state.
Trusted contributor SSH signatures passed before source export. Original source
manifests were unchanged afterward; binary hashes are in the receipt.

- Independent local composition: **15 groups passed**, 1.234 seconds. Includes
  public API/original-JSON CLI/HTML, synthetic history/rules/PF views, authentication,
  restart/expiry and owned product/listener cleanup.
- Named consumers: **8 groups passed**, 0.606 seconds. Includes exact named-check
  vectors, consumer denials, escaped future values and owned cleanup. This is
  portable consumer evidence, not actual ntpd composition.
- Node CSP fixture: **3 tests passed**, zero skips, 0.237 seconds under Node
  26.8.1; strict policy/pin/capture boundary checks only.

Every build/check returned zero within its original outer bound, with its owned
process group absent after sole reap. The product checker independently verified
its child/listener cleanup. Logs retain fixed IDs only; no token or raw browser
request is published. No native VM, live credential, service, CSP or product source
was changed. The previously missing *portable paired composition* is now supplied;
actual browser/CSP and affected native gates below remain unrun.

## Actual browser/CSP acceptance when a surface is available

Keep Console #15/#17 open. On each actual Safari, Firefox and clean standalone
Chromium, record the full browser/OS version, fixture/asset hashes, viewport/DPR,
complete bounded baseline/chart/control outcomes and source preservation. Use
the same strict policy and deliberate blocked eval/inline-script/style controls.
Any unexpected event or capture overflow keeps the strict gate failed. Preserve
the historical annotation event and its inference; matching baseline/chart events
are not a whitelist or definitive attribution.

Then exercise actual advertised Console views: keyboard/focus/error/reload,
JavaScript disabled, light/dark, reduced motion, narrow/zoom and screen reader;
generation pin/expiry and real HTMX swaps must agree with ordinary-page evidence.
The synthetic chart fixture cannot qualify this product matrix or heap/listener
cleanup. Missing browser/environment access is an evidence blocker, not a source
change to manufacture or permission to weaken CSP.

## Fresh native execution packet — prepare, do not execute

Before any native run, submit a fresh packet naming these three immutable source
and toolchain identities, disposable OpenBSD **7.9 AMD64** fixture/base hashes,
authenticated patch lineage, original process/VM/transport limits, exact controller
selection, sole-wait/group ownership, baseline snapshots and teardown verification.
No caller-supplied native target, PID, command or old approval is reusable. Do not
resume an old VM or infer that historical source/toolchain receipts apply.

The packet must include these existing profiles with their original complete
assertions; candidate-specific input compatibility and aggregate run cost must
be checked before selecting the final campaign:

| Area | Existing owner/target | Required result; exclusions stay explicit |
|---|---|---|
| CGo/native startup and read boundary | Core native startup/helper/rule/ntpd prerequisites; Conformance `native-read` | Actual CGo compiler identity, root refusal, fixed caller/confinement/FD policy, exact API/CLI/HTML parity and no-change snapshots |
| Labelled rules and helper failure | Conformance `native-rules` plus relevant prerequisite suites | Independent pfctl counters/pages, stale/missing facts, retained interlocks, explicit recovery, owned descendants and cleanup |
| Named checks and ntpd | `native-named-checks`, `native-ntpd-consumers` | Real daemon predicate versus unknown/missing/stale, all required admission/rights/cohort/lifecycle groups, no native support inferred from host fixtures |
| History and clock transitions | `native-history` with its current grouped Test Design | Independent wall rollback/restoration, exact null timing gaps and pinned consumer parity; genuine reset/within-command overlap gaps remain if unexercised |
| Forwarding independence | `native-forwarding-core`, `native-forwarding-console`, PF/rule/admission/active and ntpd profiles as scoped | Independent IPv4/IPv6 effects and unchanged routing/PF/topology/services through each selected failure; no profile substitutes for another |
| Resource pilot | `native-resources` | Current exact-candidate memory/CPU/cached-page and calibrated reaped-child accounting; sustained p95/soak/hardware acceptance remains separate |
| Failure and restoration | Every chosen profile | Original failed/skipped attempts, source/base/patch identity, bootstrap authority revocation, exact process/socket/state cleanup, VM destruction and base invariance |

Resolve each controller's current source/toolchain and all input hashes before
launch; never execute the table as an unattended shell sequence. Retain native
startup suites' compile-only versus execution distinctions, original deadlines
and mandatory assertions. If an exact package/profile prerequisite is missing,
stop that profile with a named blocker rather than expanding privilege or budgets.

## Review and merge boundary

Publish new portable receipts at their exact candidates. The security-patch trio
stays Draft until paired local composition and the required affected native
runtime/privilege/no-change/cleanup gates actually pass and independent review
clears the same heads. Browser acceptance and complete M1 are separate open
gates; neither architecture documentation nor source scans close them. This
planning document may undergo its own normal review without claiming the three
product drafts are mergeable or authorizing native execution.
