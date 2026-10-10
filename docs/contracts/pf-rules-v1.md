# PF rule observations v1

Status: Proposed with ADR 0020. Additive to [management v1](management-v1.md).
Synthetic vectors: `pf-rules-v1-examples.json`. Native qualification is separate.

Authenticated `GET /api/v1/observations/current/pf-rules` selects one cached
section and a page. Query, authentication, error and pagination semantics match
existing list resources: optional exact `generation`, `limit` 1–500 (default100),
or an exclusive resource/generation/offset/limit-bound `cursor`. Expired generation
returns410, pending503, unconfigured501. No selector executes a native read.

The response has `version:1`, `observation`, `section`, `scope`, `scanned`, `page`.
Section has the usual state/latest_status, attempt and successful-fact intervals,
and count. Count and page total mean labelled rows; scanned means returned native
main-ruleset rows, including unlabelled rows. Scope is `main-labelled-only`.
With missing facts scope/scanned/count/fact timestamps/page total/items are null.
A successful empty result has count/total0, items[], scope present and scanned0
(or positive scanned if only unlabelled rows exist). A failed latest attempt
retains prior facts with their own timestamps and state stale. No partial facts
are published when native limits or transport validation fail.

Rows contain `number` (bounded uint32 ordinal), `label` (1–63 UTF-8 bytes, no
controls), and six uint64 decimal strings: `evaluations`, `packets_in`, `bytes_in`,
`packets_out`, `bytes_out`, `state_creations`. Numbers increase within a result;
holes and duplicate labels are allowed. Strings preserve values through uint64
maximum. These are raw totals, not rates. Ordinals and labels do not establish
identity across reads/reloads. Omitted unlabelled rules and nested anchors are
outside this scope; this is not a complete effective-access or ruleset view.

The current summary optionally adds `pf_rules` containing section metadata plus
scope/scanned, without rows. Status adds `implemented.pf_rules`: true means the
reader was explicitly configured, not current connectivity or listener health.
Existing aggregate `pf` fields, endpoint and precision are unchanged.
`arxwallctl ... pf-rules` returns one original response; its existing generation,
limit and cursor flags apply. It never retries or automatically walks pages.
Labels are untrusted content; HTML consumers must escape them.
