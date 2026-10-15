# Service-health Test Design

Status: Design reviewed in [Core PR #80](https://github.com/gonz0w/arxwall-core/pull/80) (merged 2026-10-15). Date: 2026-10-15.
Scope: [Core #42](https://github.com/gonz0w/arxwall-core/issues/42);
[HLTH-001–HLTH-007](README.md), [engineering design](EDD.md),
M1 NATIVE-01, FAIL-01, PRIV-01, CONTRACT-01, LIMIT-01, PERF-01,
NOCHANGE-01, RESTART-01 and BUILD-01. The subsequent
[native receipt](../../../research/M1/ntpd-authority-research-2026-10-15.md)
executes the authority/owned-capture subset of HLTH-R01/R03 only. No full row
below was complete at that authority candidate, which did not execute
functional-health parsing/semantics.
The later [release-pinned protocol receipt](../../../research/M1/ntpd-status-protocol-research-2026-10-15.md)
qualifies further source/decoder/unsynchronized-bracket/transport subsets of
HLTH-R01/R02/R03. Native synchronized state, other formatter branches, endpoint
replacement and full confinement/product acceptance remain open; no complete
row is claimed from that finite profile.

| Test ID / stage | Exercise and oracle | Required result |
|---|---|---|
| HLTH-R01 / primitive | Exact guest executable/source/manual hashes; independently corroborated collector identity/groups, socket metadata and daemon peer credentials | Establish the actual 7.9 authority and interpretation boundary; root and unprivileged outcomes reported separately. Incomplete or unverifiable authority cannot qualify access. |
| HLTH-R02 / primitive | Fixed ntpctl status on the existing owned-VM endpoint, independently decoded native status brackets | A complete synchronization result agrees with independent observations; state changes during brackets are explicit. Unsynchronized is valid data. Absent/denied/unknown/timeout does not become an unsynchronized or healthy fact. |
| HLTH-R03 / primitive | Owned fake endpoint/utility: replacement peer, absent/refused connection, stalls, early EOF, conflicting/unknown/truncated output, stdout/stderr limits and failed exit after valid text | Exact typed refusal/no facts, bounded deadline and owned cleanup. Synthetic outcomes remain separate from real daemon coverage. No stderr substring implies errno or service absence. |
| HLTH-D01 / design gate | Review R01–R03 outcomes, fixed operation and privileges, exact contract/vectors, budgets, dependency and confinement decisions | Named reviewed decision before runtime/consumer implementation. Unavailable access leaves a documented acceptance gap, never broader Core privilege. |
| HLTH-P01 / implementation | Parser properties and bounded fuzz over complete/native and malformed/synthetic frames | Exact supported grammar, enums, ranges and duplicate handling; no partial fact, arbitrary text, secret or non-finite numeric result. Every actual native format variant needs a retained sanitized regression. |
| HLTH-C01 / implementation | Shared scheduler/cache ownership, late-check deadline, cancellation, concurrency and freshness boundaries | One collection only; no per-request command; total 15-second budget holds. Deep-copy ownership, exact pinned evidence and original fact times; failures preserve stale facts or missing, never fabricate a fresh result. |
| HLTH-A01 / implementation | API/CLI public contract, old/new Core/consumer pairings, exact generations, expired/pending/missing/error responses, rejected arbitrary check/target/path fields | Authentication and authority before cache access; original response/no hidden retry, no mixed generation or native execution. Existing services v1 health/enablement stay literal unknown. |
| HLTH-U01 / consumer | Console full/fragment/no-JS, keyboard, light/dark, reduced motion and narrow/screen-reader presentation | Display named predicate, local scope, latest attempt and source time; unsynchronized differs from unavailable. Stale satisfied evidence never appears as current success. Optional absence creates no appliance alarm. |
| HLTH-N01 / independent | Public black-box API/CLI/Console against independent native oracle and owned fault fixtures at exact source candidates | Agree on facts, check result, status, timestamps, stale retention and recovery. No Core private imports or reuse of its parser as the independent oracle. |
| HLTH-N02 / preservation | Before/after configuration/PF/routes/service metadata plus existing IPv4/IPv6 forwarding streams during collection/failure/restart | No observer-induced mutation or forwarding interruption; do not start/enable ntpd, alter clock, issue network probes or relax socket permissions. Failures remain unqualified and preserved. |
| HLTH-N03 / resources | Declared fixture, idle/refresh/read load, concurrent collectors' children/descriptors, CPU/RSS and public-read latency | Native numeric measurements with identities and hardware/VM limits, bounded cleanup and one shared collection. A fixed output cap alone does not qualify process memory, fairness or the full M1 budget. |

HLTH-R01–R03 retain the unexecuted research cases described above. If the existing VM has no
usable real daemon endpoint, report that native success was unexecuted, alongside
the actual denial/absence and synthetic results. Neither a root-only success nor
a fake synchronized frame clears the unprivileged/runtime gate. Do not configure
or launch a real time-adjusting daemon to obtain a preferred test outcome.

For each primitive attempt record exact full signed source revisions, selected
source/tool/header/manual hashes, OS/patch/compiler/Go/CGo/emulator profile,
actual execution identities, bounds, native/synthetic cases, outcomes and teardown.
Publish only allowlisted assertions, check IDs, counts, hashes and bounded typed
non-sensitive results. Raw replies, private identities/socket inventories and
diagnostics stay in ignored local artifacts. Preserve failed attempts and name
unexecuted cases instead of weakening receipt promotion.

Run the repository foundation gates for the proposal. Research implementation
adds meaningful guard/parser/race/fuzz tests and actual native execution as
applicable. Product implementation then needs its own exact native qualification;
the primitive receipt, a later merge SHA and cross-builds cannot substitute for it.
Historical service-presence and Conformance receipts keep their original scope.

Keep Core #42's design/runtime criteria open until their full scoped decisions
and evidence are present. Console and Conformance changes remain in their owning
repositories, linked to the reviewed public contract. Keep related scenarios in
the existing issues and deliver complete groups, rather than a new issue/PR for
each status or malformed-output vector. Full M1 and all remaining services stay
open after any one named ntpd check qualifies.

The later [ntpd implementation Test Design](ntpd-TDD.md) expands HLTH-D01 and
the product cases against the exact proposed boundary/contract. It is a new
proposal; PR80/81/82 do not qualify that loop or approve its product authority.
