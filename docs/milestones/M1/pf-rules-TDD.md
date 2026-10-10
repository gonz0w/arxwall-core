# Labelled PF rule reader Test Design

Date: 2026-10-10. Scope: [ADR 0013](../../adr/0013-pf-labelled-rule-reader.md).

| ID | Exercise | Required result |
|---|---|---|
| RULE-01 | Disposable root rules with duplicate/spaced labels, unlabelled rule and nested anchor | Only labelled main rules; native rule numbers preserved; raw counters agree with independent per-number pfctl reads |
| RULE-02 | Nonzero loopback fixture counters and repeated dropped/unveiled reads | Exact integers; no ticket exhaustion; PF descriptors closed before stdio pledge/output; existing helper pledge unchanged |
| RULE-03 | Empty, early/late end, duplicate/decreasing/out-of-range numbers, invalid labels | Honest empty success or explicit malformed error; no partial facts |
| RULE-04 | 512/513 labels, 4096/4097 scan budget, begin/read/release errors and EBUSY | Bounds enforced; acquired ticket always released; cleanup failure invalidates descriptor |
| RULE-05 | Concurrent close/read, zero/closed reader, unsupported host | Owned capability cannot become stdin or a reused FD; explicit refusal |
| RULE-06 | Independent DIOCSTOP and PF_GET_CLR_CNTR on O_RDONLY descriptor | Kernel rejects mutations; rules/counters remain intact |
| RULE-07 | Before/after rules, configuration, forwarding settings, services and route topology | Unchanged during observation phase; disposable VM disposed and base image unchanged |
| RULE-08 | Rule reads under pf pledge in a separate diagnostic error-mode probe | ENOSYS; incompatibility recorded; never weaken the production aggregate helper's pledge |

Portable lifecycle tests inject typed native results; they do not qualify the ABI.
Fuzz labels and sequencing; race-test the shared descriptor lifecycle. Native CGo
qualification uses the pinned isolated OpenBSD 7.9 AMD64 profile, records exact
candidate/source/binary/header/kernel hashes and requires named outcomes. Public
receipts retain sanitized metadata/assertions, never native inventory or raw logs.
Run foundation gates and existing helper/native security regressions. Helper wire,
cache, API, CLI, Console and chart acceptance remain separate follow-up increments.
A reviewed one-shot worker/broker is required before production transport can use
the pre-pledge reader; this test worker does not qualify that process architecture.
