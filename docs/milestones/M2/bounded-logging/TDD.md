# L-D01/1: bounded firewall event Test Design

Status: Concrete source-preview Test Design; no case below is a native receipt.
Date: 2026-10-20.
Refs Core #46; [PRD](PRD.md), [EDD](EDD.md). Tests use synthetic identities,
documentation addresses and disposable fixtures. No native campaign is authorized.

## Source and design review

| Case | Independent evidence required |
|---|---|
| L-SEMANTICS | Inspect retained 7.9 parser and PF paths; compare every original ordered decision before/after selector insertion, including allocation failure, above-threshold skip and state hits |
| L-ATTRIBUTION | Prove selector-to-deny adjacency and exact predicate identity; label a match as a match, never final disposition; refuse stale/unknown generation, anchors or mappings |
| L-BOUNDS | Independently derive selector/rule/PF/review/work counts, whole-input refusal and each journal/frame/output bound |
| L-PRIVACY | Inspect full pflog layout and delivery path; byte-precise fixture proves UIDs/PIDs, tuple and payload cannot reach the metadata channel |
| L-LOSS | Distinguish each processing-stage loss, unknown kernel loss, saturation, eviction/expiration and empty retained history |
| L-LIFECYCLE | Reader, queue and mapping epochs; explicit unavailable/restart/artifact-change state; stop/reap and failed collection cannot present fresh empty success |
| L-PRESSURE | Later native qualification of packet disposition, selector allocation failure, offered-load work, BPF delivery/loss and application pressure independently |

Before product code, a separate reviewer must inspect exact release-source
bindings and the full packet. Any subsequent logging compiler implementation
requires independent literal PF bytes, labels, counts, policy/facts/review hashes
and expected semantic cases frozen before renderer edits. Expected bytes must
not import the product renderer or accept its own claim of correct admission.

For an eventual deny-only source preview, cover ordered overlapping allow/deny
predecessors, disabled/empty deny intent, IPv4/IPv6 TCP/UDP and supported ICMP,
normalized source/destination splitting, source-NAT/publication interaction if
that profile admits it, default/control/management exclusions, exact adjacency
and explicit refusal of all allow logging including disabled intent. Confirm
existing compiler bytes/hashes and all old refusals remain unchanged. Validate
32 selectors and 33 refusal, combined 4096 rules and cap+1, complete PF/review byte
and charged-work boundaries, no partial artifact and immutable concurrent reads.

The journal implementation must test 0/20/40 admission/refill, fractional elapsed
time, same-time bursts, long idle saturation, backward time, overflow and exhausted
sequence; 1024/1025 slots and exact 512-byte record refusal; TTL just before/at/after
15 minutes; 128/129 records and exact 64-KiB/cap+1 read; every loss counter and its
saturation flag; restart/mapping invalidation and unavailable versus empty. Tests
must independently assert expected record bytes and absence of forbidden fields.
Do not add an unconnected journal merely to satisfy this test list.

## Future native qualification, separately authorized

1. Compile exact layout assertions on OpenBSD 7.9 AMD64. Parse only the fixed PF
   candidate and independently verify rule order, predicate identity, log options
   and fixed sink ownership. Syntax success does not establish packet behavior.
2. Exercise fresh explicit-deny matches below/above the threshold, earlier winning
   allows/denies, stock state hits and permitted subsequent rules. Compare logging
   disabled/enabled disposition with independent clients. Inject selector allocation
   failure if a safe owned fixture permits it; otherwise mark that case untested.
   Never claim broad memory-exhaustion proof from a synthetic portable model.
3. Prove BPF capture length and batch framing from actual delivered bytes. Synthetic
   packet/header secrets, rewritten tuples, process identities and payload must be
   absent from the delivered 44-byte prefix and sanitized output. Malformed headers,
   layouts, packet lengths, foreign interfaces/anchors and mappings refuse. No raw
   capture is retained in source, evidence or ordinary logs.
4. Qualify native read ownership and confinement: wrong caller/source, unsafe sink,
   extra descriptors, stalled/noisy/partial reader, cancellation, failed privilege
   drop, reader death and unresolved reap. Failure must not create or change PF
   rules, enable a sink, flush states or open a fallback collector.
5. Independently measure idle and offered-load CPU, memory, fixed BPF buffer/batch,
   kernel/source loss, parsing work and bounded output under a denial flood with
   slow/absent consumers. Include threshold decay, rapid bursts and fixed-width
   counter behavior; do not infer a strict input-rate cap from `max-pkt-rate`.
   Record exact hardware/build, load, duration, limits and all unsupported rates.
6. Change/reload artifact and restart reader/Core independently. No record may be
   relabeled across an uncertain generation boundary. Actual binding and continuity
   must fail unavailable when they cannot be established; stable bytes alone are
   insufficient. Activation itself remains Core #45 work with its own authority.

Any later public view also needs versioned contract, authenticated API/CLI/Console,
no-JS/escaping and independent consumer tests. Required repository checks and
appropriate focused race/fuzz/advisory review qualify only their actual candidate
and source scope. Keep failed attempts, unknown outcomes and unrun gates separate.

For L-P01/1, validate local links, repository hygiene/secrets, required repository
checks, focused source/race/static/advisory checks and separately bounded model,
filter, SNAT, publication and deny-sample fuzz checks. Independently review the
complete diff and exact source-bound evidence. These new-candidate checks do not
upgrade completed Core100 receipts or claim native coverage.
PR creation, signatures/DCO, required CI, exact-head/base review and normal merge
remain required. A merged design cannot close #46, #45, M2 or native acceptance.
