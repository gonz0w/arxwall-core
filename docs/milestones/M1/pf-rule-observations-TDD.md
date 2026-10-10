# PF rule observations Test Design

Status: Proposed for ADR 0020. Date: 2026-10-10.

| ID | Requirement | Exercise and acceptance |
|---|---|---|
| RULE-VIEW-01 | M1-001/003 | Fixed profile/identity/path, unsafe namespace refusal and existing connected root authority before request; no startup/recovery authority |
| RULE-VIEW-02 | M1-002/007 | Deep ownership, bounded valid frames, late/canceled reads, serialized optional collector, honest empty/missing/stale facts and exact prior generations |
| RULE-VIEW-03 | M1-004/005 | Authenticated pages/summary/capability/CLI; all six maximum uint64 strings, duplicate labels, ordinal holes; cursor binding/expiry, original response and no native work in HTTP |
| RULE-VIEW-04 | M1-001/005 | Actual CGo listener/Core/API/CLI totals fall within independent before/after pfctl counter bounds, with matching scope and ordinals on disposable OpenBSD 7.9 AMD64 |
| RULE-VIEW-05 | M1-002/003 | Owned listener outage retains stale facts while inventory continues; old pinned reads stable; Core performs no namespace/journal repair; explicit fixture recovery resumes facts |
| RULE-VIEW-06 | M1-008/009 | All preceding native listener groups, exact source closure, unchanged base/config/routes/services/PF comparisons, key rotation and teardown; no live network |

Host gates: make check lint test secrets go-check, whole-suite race and bounded
fuzz. Contract vectors are synthetic and checked against actual encoding. Native
qualification must require every named assertion and suite; absence/skip is not
success. The native fixture alone may start/stop root listener processes and
reconcile its own stopped, empty-interlock namespace. Host/cross tests alone
cannot qualify production native behavior. Console, installed services, rule
history and full M1 forwarding/performance acceptance remain separate work.

The public probe uses monotonic before/after bounds because its own loopback
HTTP traffic evaluates PF rules. Do not require unchanged counters or imply an
atomic rules/counter snapshot. Regression tests cover changed/zero/max-precision
intervals and refusal of resets, out-of-range values, wrong ordinals/labels and
incomplete rows.
