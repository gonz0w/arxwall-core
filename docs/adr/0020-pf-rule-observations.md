# ADR 0020: Cached public PF rule observations

Status: Proposed for this implementation PR. Date: 2026-10-10.
Related: ADR 0019, M1 PRD M1-001/002/003/005/007/009,
[contract](../contracts/pf-rules-v1.md),
[Test Design](../milestones/M1/pf-rule-observations-TDD.md).

## Decision

Explicit foreground `serve --development --pf-rules` attaches a fixed listener
client to Core's single collector. Production builds dial only
`/var/run/arxwall-rule-read/read.sock`; the compile-time `arxrulefixture` tag
selects only the literal disposable listener path from ADR 0019. No runtime
path, native operation, environment override, process startup, socket removal,
journal reconciliation or retry is supplied by HTTP, CLI or this client.
The client requires OpenBSD 7.9 AMD64 with CGo and real/effective UID/GID 65534.
Check the root-owned non-writable ancestors, exact namespace/socket modes and
groups before dialing, then use the existing root-peer-verified connected read.
One ten-second budget includes dial, response and EOF, within the existing
fifteen-second collection budget. Aggregate PF remains independently optional.

Store the complete bounded private result in a separate section, deep-copying
rows at publication and on reads. Preserve the existing eight generations,
thirty-second freshness projection and latest-attempt versus successful-fact
intervals. Failure retains old facts as stale; first failure has missing facts.
The configured capability is not listener health. Core never infers that a
completed read proves listener health after completion, and cannot clear its
persistent interlock. Cache restart loses ephemeral facts and generation IDs.

Add authenticated generation-bound `/pf-rules` pages, optional `pf_rules` summary
metadata and the `implemented.pf_rules` capability. All six uint64 counters are
exact decimal strings. Scope is always explicit; only labelled main-ruleset
rows are present. Duplicate labels and ordinal holes are preserved. Rule numbers
identify rows within one read only, so this increment adds no rule rates/history,
reload correlation, raw policy or complete-rule coverage claims. Console follows
in its own scoped change after this contract is reviewed.

## Qualification and limits

Meaningful cache, API, CLI, failure and source-closure tests precede a signed
native candidate. A disposable native driver runs preceding listener/worker gates
and actual listener/cache/API/CLI composition with an independent pfctl oracle,
cached pages, outage and operator-controlled recovery. Production variants are
compiled; disposable path variants alone run. No account or service installation,
network adoption or full M1 acceptance is claimed. Base listener threat and
recovery limits in ADR 0019 continue to apply.
