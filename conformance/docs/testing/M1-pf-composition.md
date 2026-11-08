# M1 independent aggregate PF conformance

Status: Implemented candidate with scoped
[native evidence](../research/M1/pf-conformance-2026-10-10.md) at exact revisions.
Related: [decision 0003](../decisions/0003-independent-pf-composition.md) and Core's
M1 PRD/EDD/Test Design and aggregate PF contract under ADR 0010.

| Mandatory PF composition check | Required behavior | M1 trace |
|---|---|---|
| pf-missing-api-cli-console | Explicit configured-but-missing PF state, null facts/times/count, no inferred disabled or zero | FAIL-01, CONTRACT-01 |
| pf-helper-authority-and-request-denial | Root denied; correct UID accepted; unknown field/operation, duplicate, trailing, oversized and passed-FD requests denied; healthy afterward | PRIV-01 subset |
| pf-native-oracle-api-cli-console-and-cache | Stable independent pfctl facts, exact selected public/CLI/HTML section, 20 pinned reads, capability/auth/selector checks | NATIVE-01, CONTRACT-01, AUTH-01 subset |
| pf-helper-outage-retains-stale-facts | Same Core; new stale native-error facts preserve successful interval; OS inventory ready; old selection unchanged | FAIL-01, RESTART-01 |
| pf-helper-restart-recovers-same-core | Owned helper restart recovers public/CLI/HTML; selected stale generation stays unchanged | RESTART-01, CONTRACT-01 |
| pf-restart-expires-selection | Core restart; same running Console; old PF selection 410 through API/CLI/HTML with no fallback | RESTART-01, CONTRACT-01 |
| pf-owned-process-and-listener-shutdown | Reap owned Console/Core/helper, release TCP listeners, helper socket refuses connections | LIMIT-01 subset |

The [ordinary read composition](M1-read-composition.md) adds one mandatory
`pf-synthetic-console-facts-and-freshness` check on portable/native profiles.
It uses the actual compiled Console, a private loopback fixed backend, four
published vectors and two deliberate additive/malformed mutations. Exact large
counts, genuine zero, missing and stale status/timestamps match an independent
HTML oracle. Unknown text remains escaped; numeric state_count produces 502
without a PF facts panel. These cases are explicitly synthetic.

Independent component regressions cover invalid null/count/type/time relationships,
uint64 precision/overflow, PF text-oracle missing/duplicate/changed output and
fabricated HTML facts/status/duplicate metrics. Three bounded host fuzz targets
cover envelopes, history/HTML and PF/public/native-text inputs. Native mutation
fuzzing is not claimed; all named component tests and seeds must pass.

Run `make check lint test secrets go-check go-race go-fuzz local-composition`,
then commit all three candidates and run `make native-read`. The driver requires
sixteen ordinary native checks, seven PF checks, ordinary checker root refusal,
PF controller unprivileged refusal, all named component passes, unchanged source,
snapshots, bootstrap-key rejection, VM teardown and base-image comparison. Omission
or a portable profile cannot qualify. Private diagnostics stay in ignored .tools.

Scope: aggregate enabled/state count only; no raw rules/state, rule counters,
packaged privilege/service startup, native stress/descriptor-pressure budgets,
independent route/counter accuracy, IPv4/IPv6 forwarding continuity, hardware
qualification, browser accessibility or complete M1 acceptance.
