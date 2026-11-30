# L-D01/1: bounded firewall event engineering design

Status: Concrete source-preview design for independent review, 2026-10-20;
no implemented runtime logging capability.
Refs Core #46. Read [PRD](PRD.md) and [Test Design](TDD.md).
The adopted stock PF 7.9 baseline and deferred Core #97 remain unchanged.

## Release-source inspection boundary

This is a narrow inspection of retained OpenBSD 7.9 release inputs, not platform
research, a kernel patch, native execution or a new source-download campaign.
The archives match earlier retained release-manifest bindings; no new signature
or native qualification is asserted here. Selected files were read locally:

| Input | SHA-256 |
|---|---|
| `sys.tar.gz` | `c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1` |
| `src.tar.gz` | `fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b` |
| `sys/net/pf.c` | `9d08d711b85f07dd61483cf7b2b053eb5a699f985e325d253247dc511228618c` |
| `sbin/pfctl/parse.y` | `bdebd356eabeb8660f383f9066afc7515bbd2aa83c6c6fdb1ab3ade72521517d` |
| `share/man/man5/pf.conf.5` | `d97e13a13f1535c49c5191575db1bde5255e3f89a2332cda46d0bc7529c94f58` |
| `sys/net/if_pflog.c` | `73911379514a1e6fabf3011166905b356d096497ac60f973645589c6d42c861c` |

The manual's `max-pkt-rate` section describes a threshold on matching rules and
states, including rule nonmatch above the threshold. Parser `MAXPKTRATE` handling
and filter option assignment admit the option on a match rule. In `pf.c`,
`pf_match_rule` applies that threshold before the PF_MATCH branch. Exceeding it
skips that rule; it does not directly skip the following ordinary decision.

However, the PF_MATCH branch allocates a rule item with nonblocking pool access.
Allocation failure returns PF_TEST_FAIL; `pf_test_rule` follows its default-drop
cleanup. A log-only match before an allow can therefore add a new packet denial.
Putting the threshold on the existing pass rule instead also changes access:
above the threshold that pass stops matching. Neither is an acceptable general
implementation of policy-v1 `log=bounded` under LOG-01.

Plain match logging calls `pflog_packet` immediately. Plain log action can be
carried in accumulated actions; only PF_LOG_ALL is retained for state logging.
The first subset must never set `all`, `matches`, `user`, translation, state,
queue, priority, tag, routing or normalization actions on its log selector.
An immediate match log reports a match action; it must never be published as
observed final pass/drop or packet delivery.

`pf_add_threshold` uses uptime seconds, decay and a fixed-width counter; it is
not a token bucket. High offered load and counter arithmetic are reasons not to
derive an arbitrary-window upper bound from `1/1`. Native PF processing still
runs on offered traffic. Downstream dropping, BPF truncation and a bounded queue
cannot retroactively cap kernel evaluation or log-generation work.

## Candidate deny-only lowering

Restricting selectors to an already-winning explicit `block ... quick` avoids
the newly denied-allow case: a selector allocation failure drops the same tuple
that the unchanged following rule intended to drop. This is a source argument,
not qualification of all native side effects. Each selector must be immediately
adjacent to an identical ingress/interface/family/protocol/source/destination/
port-or-ICMP predicate. Previous quick rules remain before both. No selector may
be hoisted, shared with an allow, placed before translation, or changed to an
approximate broad selector for efficiency. Later allows remain untouched.

The proposed numeric form is `match in log (to pflog0) on IF ... max-pkt-rate 1/1
label LABEL`, immediately followed by the existing identical `block in quick`
predicate and original deny label. The log label is a separate compiler-owned
ordinal, never a caller-selected native expression. `pflog0` is the fixed
engineering choice for this source profile, not permission
to create, reconfigure, open or share that interface. Exclusive Arxwall ownership
and confinement are requirements before runtime use; no current collector or
guardian operation provides them.

Every expanded source/destination/service fragment consumes one of 32 selectors,
one extra native rule, its byte budget and an attribution entry. A whole candidate
refuses beyond any bound, without partial logs or fewer policy matches. The
existing 4096-rule, 1-MiB PF, 2-MiB review, prefix and charged-work limits remain.
No source cap is described as a native resource result. A future new compiler
profile must enumerate every log selector with its original deny label, stable
intent ID, normalized predicates and unsupported coverage. Old profiles retain
their byte-exact behavior and refusal semantics.

## Minimal capture and privilege boundary still to qualify

Retained `if_pflog.c` constructs a pflog header with interface/ruleset names,
rule numbers, UIDs/PIDs, rewritten addresses and ports, then passes the header
and packet to BPF. Merely asking for a pflog header still captures private tuples;
it does not satisfy LOG-04. No pcap file, full header read or standard packet-log
daemon is selected by this packet.

The candidate is a fixed native BPF filter that returns only the initial header
prefix through the two rule-number fields, before `uid` and all tuple fields.
For the inspected 7.9 layout this prefix is 44 bytes; native compile-time layout
assertions and filter-delivery tests must establish that exact bound. It retains
only enough information to validate family, reason, action and a generation-bound
rule mapping. Interface/ruleset names in the prefix are checked against fixed
ownership and discarded before transport. BPF record framing is separate and
also needs a finite buffer and batch budget. Truncation must happen in the kernel
delivery filter; reading sensitive bytes then discarding them is weaker privacy.

No existing M1 PF read descriptor, cache flag, socket group, guardian write
authority or caller boolean is reused as capture permission. A separately reviewed
fixed native reader must establish exclusive sink ownership, exact filter/device
setup, permanent privilege drop, closed descriptor set, confinement, bounded
nonblocking reads, stop/reap and sanitized output. Core must receive metadata
only. This is an unresolved native read-authority/ownership mechanism, not an
ordinary rate or encoding parameter and not a request to design a generic broker.

## Collector and journal semantics selected for future implementation

The reader-to-Core frame must bind installed artifact digest, native generation,
reader epoch and one bounded batch. A supplied policy digest or private frame
alone does not establish current authority. Unknown or mixed generations, foreign
anchors, unmapped rule numbers, incompatible layout, unknown action/reason/family,
records shorter than the fixed admitted prefix, trailing bytes or declared batch
length over cap refuse the batch. Intentional kernel capture at the fixed prefix
length is expected; the full pflog header length is larger and must match the
qualified layout rather than be mistaken for a delivered full header.
The actual private channel/identities belong to the native read-boundary review;
no wire schema, FD passing convention or guardian operation is invented here.

After authoritative attribution and sanitization, use the PRD's global token
bucket, fixed slots, TTL and read caps. Refill by nondecreasing monotonic elapsed
time with checked arithmetic and capacity saturation; a backward time input is an
error, not fresh allowance. Charge before queue append; never wait for a consumer
or spawn a worker per record. Time and sequence exhaustion disable new admission
with explicit status; do not wrap into a fresh epoch. Every counter saturates
with a visible saturation flag. Output contains no raw native diagnostic text.

The public view will require its own versioned contract and authenticated
management/consumer review; this packet adds no endpoint. Sampling gaps, eviction,
source-reported drops, attribution refusal and stale/unavailable state must remain
separate. Event rates are not traffic rates. Missing samples never justify
automatic permission, rate blocking, policy changes, state flush or recovery.

## L-P01/1 source-preview contract

Add `CompileDenySamples` over the existing immutable Candidate and
`declared-static-publication-v1` facts. It retains static SNAT/publication support
and their exact intent, route, listener and permission restrictions. The compiler
profile is `openbsd-7.9-routed-static-deny-sample-v1`; header is
`# Arxwall L-P01/1 declared-static explicit-deny sample preview`. Reuse the
publication facts digest domain because the declared fact shape is unchanged.
The distinct compiler profile binds the added source semantics. No input adds a
capture permission, sink-ready boolean or native observation.

Old F-L01/F-S01/F-P01 entry points remain byte exact and refuse all bounded-log
intent. Only the new entry point accepts bounded deny intent. It refuses bounded
allow intent even when disabled, before facts parsing. A disabled bounded deny
has no selector. An empty normalized deny remains empty; it does not select a
broader tuple. Zero bounded-deny intent is accepted under the new profile with
zero selectors; this never falls back to an older compiler profile.

Keep each existing deny label unchanged. Add its immediately preceding log label
by replacing the `_d_ORDINAL` suffix with `_l_ORDINAL`. Both labels count in the
rule review's ordered `labels` and `native_rule_count`; the global native count
includes every added sampler. New root `logging` has exactly `event_kind`,
`sink`, `collector_status`, `native_selector_limit`, `native_selector_count`,
`threshold` and `selectors`. Their fixed values are `explicit-deny-match`,
`pflog0`, `unavailable`, 32, actual selector count and
`{packets:1,seconds:1,semantics:"stock-pf-decaying"}`. Each selector in emission
order has exactly `rule_id`, `log_label`, `deny_label`, `native_rule_index` and
`deny_rule_index`. Indices are zero-based positions in the emitted native-rule
sequence, excluding tables/options/comments; native parse must later verify
these source positions against actual PF numbering before attribution.

Retain the publication review and replace only its unsupported-logging gap with:
`Static IPv4 TCP/UDP source NAT/publication and explicit-deny log selection are supported as source previews; allow logging is unsupported.`
Append `Deny log matches are sampled intent, not observed final disposition or a strict kernel-rate/resource bound.`
and `Logging sink ownership, metadata-only collection and runtime bounded retention are unqualified and unavailable.`
No journal/resource target is reported as implemented behavior. Exceeding 32
selectors or any existing artifact/work budget is ErrBudget and returns nil.
Unsupported bounded allow is ErrUnsupported and returns nil. Existing error
classes, tuple/translation restrictions and detached immutable output remain.

## Runtime implementation boundary

The [L-R01/1 reader proposal](metadata-reader/PRD.md),
[engineering design](metadata-reader/EDD.md) and [Test Design](metadata-reader/TDD.md)
now make the candidate fixed BPF reader, finite framing/batches and confirmed-only
installed-map handoff concrete. [ADR 0030](../../../adr/0030-pflog-metadata-reader-boundary.md)
records adoption of the fixed guardian/confirmed-only/pre-arm semantics on
2026-10-21; actual guardian/installed-map authority and complete old-kernel-producer
exclusion remain unresolved. It adds no runtime
reader, guardian operation or usable logging claim.

Implement only the existing-compiler source extension after independent design
and literal-vector review. Do not add an unconnected ring/logger. Runtime
qualification still needs fixed reader authority, BPF privacy/buffer delivery,
installed-generation binding and native pressure tests. A source preview must
never be used as a deployed ruleset or effective logging receipt.

Allow-rule logging would require a mechanism that avoids new admission failures,
or an explicit product decision accepting those failures. That consequential
choice is not silently made. The deny-only restriction avoids requiring it for
the first subset. Neither this packet nor a logging preview supplies Core #45's
write authority, verifier, durable arbiter, activation or recovery. Core #46 and
all native traffic/resource acceptance remain open; Core #97 stays deferred.
