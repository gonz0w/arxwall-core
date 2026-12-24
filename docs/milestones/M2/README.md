# M2 typed policy and safe change proposal

Status: **Proposal baseline reviewed by maintainer merge of [Core PR #85](https://github.com/gonz0w/arxwall-core/pull/85)
on 2026-10-16; no mutation implementation or native qualification.**
Detailed contracts remain proposals with the implementation gates below.
Date: 2026-10-16. Tracks [Core #44](https://github.com/gonz0w/arxwall-core/issues/44)
under [M2 #25](https://github.com/gonz0w/arxwall-core/issues/25).
M1 remains read-only and its outstanding acceptance is unchanged.

For [Core #47](https://github.com/gonz0w/arxwall-core/issues/47), the
[confirmed policy read](../../contracts/planning-authority-v1.md) supplies
the starting revision for review. The [installed guardian check](../../research/M2/installed-planning-read-openbsd80-2026-12-13.md)
matched that revision on an isolated appliance. The commissioned package
adds [explicit provisioning and foreground startup](../../../packaging/openbsd/README.md#provision-the-planning-reader).
See the [installed package results](../../research/M2/packaged-planning-openbsd80-2026-12-13.md).
The [service and rotation check](../../research/M2/supervised-planning-openbsd80-2026-12-14.md)
covers opt-in recovery-first startup, worker replacement and both
credentials across a cold boot. Plan submission and the Console workflow
remain open.

The maintainer adopted the [appliance watchdog/recovery-first boot direction](../../adr/0029-guardian-watchdog-boot.md)
for source implementation on 2026-10-22. This explicitly changes the 120 seconds
to confirmation admission; durable settlement may finish afterward without
competing rollback. The [first C production boundary](guardian-watchdog-source.md)
owns watchdog feeding/admission, with installed guardian and boot entries still
refusal-only. No hardware, PF mutation, boot integration or native qualification
is enabled by that source. The old ordering model remains historical evidence.

The [pending-job recovery store](guardian-pending-recovery-source.md) connects
protected fixed-name reads and exact armed/current-authority lineage to the boot
composition. It returns only old/candidate recovery intent and retains uncertain
descriptor ownership. Installed boot admission still refuses before reading a
store; no qualified store factory, authoritative publisher, idle/enrollment path,
native bundle/install verification or forwarding enablement exists yet.

The [fixed read-only store opener](guardian-store-open-source.md) connects
`/etc/arxwall/policy-state` to that real reader and boot preparation, with safe
ancestry checks and one-attempt descriptor cleanup. It does not create the store,
prove reset/storage fencing or open installed admission. Missing or ambiguous
storage refuses; the pending-job path still does not implement idle boot.

The [admitted authority settlement](guardian-commit-source.md) connects that
store and actual protected journal reader to fixed scratch publication and the
real watchdog progress hooks. It derives candidate authority only from the armed
journal, retains uncertainties and stops at storage-settled/progress3. It does
not admit a caller, mint installed PF/fresh-path proof or report confirmation.
The installed guardian wrapper still refuses before any OS operation.

The [fixed policy compiler stream](fixed-policy-compiler-source.md) connects the
existing typed policy/facts compiler to one bounded one-shot entry and exact
compiled-output readback for initial baseline data. The fixed executable/input
custody, fresh enrollment, installed map and producer-lineage owner remain absent;
the source stream neither commissions an appliance nor opens guardian admission.

The [fresh initial storage transaction](fresh-baseline-writer-source.md) derives
the existing sequence-zero record from actual compiler output and explicit
per-instance lineage, then places/readbacks/syncs baseline before authority under
the closed original-target boundary. No qualified target/compiler handoff or
installed-policy/producer proof is manufactured; all installed entries refuse.

The [prospective OpenBSD8.0 source package](../../../packaging/openbsd/README.md)
now lists the exact Core/CLI/compiler/guardian/boot/commissioning closure and
stock pkg_create recipe. Its fixed commissioning ABI connects explicit lineage
and actual compiler output to that placement body, with admission still closed.
The existing7.9 compiler/platform guards are retained, not qualified or relabeled8.0.

The [first-install administrator verifier source](administrator-enrollment-source.md)
adds a separate lineage-bound verifier and explicit ARXCI02 connection. Exact
baseline/verifier readback and durability precede authority placement; frozen
ARXCI01 remains baseline-only. No actual enrollment, runtime caller/direct-LAN
proof, fresh-target provider or installed admission is supplied.

The [boot-selected PF installation source](initial-pf-install-source.md) now connects
that enrolled boot reader and first-job PREVIOUS/CANDIDATE selection to actual
protected compiler material, complete
prebirth read-only staging, one originally owned fixed pfctl child, fixed state
clear and whole-ruleset readback. Its live owner map remains source data behind
closed admission; actual compiler-output candidate/armed durable preparation is source-connected;
same-owner pre-arm immutable staging/reader retirement, candidate/recovery loader
and CF/RF terminal publication source are connected. The
[private direct-LAN confirmation source](guardian-lan-confirmation-source.md)
connects the actual activation lifetime to its owned accepted connection and TLS
verifier child. Qualified hardware/topology/guardian/LAN startup, repeated-job rollover,
capture and effective firewall acceptance remain unavailable. It creates no transferable installed proof.

The [same-job challenge reissue source](guardian-lan-reissue-source.md) revokes
the old challenge before retiring its actual child and issuing a bounded fresh
challenge within the original deadline. It does not reset job or child budgets.
The [caller authorization](guardian-caller-authority-decision.md) and
[repeated-job storage/lifetime](guardian-rollover-decision.md) decisions remain
proposed; no positive startup/caller grant or second-job owner is inferred from
that source increment.

Read [PRD](PRD.md), [EDD](EDD.md), [Test Design](TDD.md),
[policy v1](../../contracts/policy-v1.md),
[change plans v1](../../contracts/change-plans-v1.md),
[ownership/identity decision](../../adr/0025-typed-policy-ownership.md) and
[recovery decision](../../adr/0026-policy-recovery-transaction.md) together.
These extend the earlier [change-safety proposal](../../adr/0002-change-safety.md).
They do not change any M1 endpoint, helper, credential, startup or capability flag.

The [recovery ordering experiment](recovery-ordering-model.md) supplies an
executable finite specification and unsafe-design counterexamples under Core #45.
It assumes the abstract durable arbiter; no guardian or native guarantee follows.
The [native scratch storage experiment](native-storage-experiment.md) tests
file publication, process interruption and lock identity separately; it supplies
no power-loss or commit/expiry guarantee.

The [filter-only preview scope](filter-preview-design.md) identifies the next
source compiler component after P-M01/1. The maintainer adopted its static
dual-stack control and direct trusted-LAN HTTPS confirmation directions on
2026-10-20; exact lowering still requires independent review and native behavior
remains unqualified. No activation or certificate/credential setup is authorized.
The maintainer also adopted the stock-PF baseline on 2026-10-20. The
[release-source findings](filter-preview-enforcement-gap.md) correct earlier
overstatements and defer stronger control guarantees/platform work to
[long-term backlog #97](https://github.com/gonz0w/arxwall-core/issues/97); they no
longer block source lowering. Native validation and activation gates remain.

[F-S01/1](source-nat-preview.md) adds separately reviewed static IPv4 TCP/UDP
source-NAT preview to the existing Candidate/compiler. Deterministic disjoint
source partitions preserve the original ordered access permissions; only selected
authorized egress passes carry translation. It uses declared topology and adds
no listener, publication, native operation or activation authority. F-L01 still
refuses translation-bearing candidates; native NAT/state/port/resource and #45
gates remain open.

[F-P01/1](publication-preview.md) adds separately reviewed static IPv4 TCP/UDP
publication preview in that same Candidate/compiler. The exact linked allow
keeps ordinary post-translation/direct-target semantics; the first subset
refuses any earlier overlapping rule. Declared listener inventory and explicit
source/target/tuple metadata do not establish observed exposure, native parse,
state/reply/traffic behavior, a listener or activation authority. Old F-L01 and
F-S01 compiler entry points explicitly refuse publication-bearing Candidates.

[P-R01/1](policy-change-review.md) adds complete before/after structured intent
review over two supplied immutable Candidates, including every changed object,
access-rule position and management-path field. Independent literal vectors were
frozen before implementation. This source component does not create a plan,
establish current authority or analyze effective traffic/exposure. Even intent
refused by a lowerer, such as bounded logging, remains inspectable.

The proposed [L-D01/1 bounded-logging requirements](bounded-logging/PRD.md),
[engineering design](bounded-logging/EDD.md) and [Test Design](bounded-logging/TDD.md)
settle a minimal deny-match sample, privacy/loss/retention defaults and exact
source/native review gates. Stock PF log selection can couple allocation failure
to admission; the first candidate therefore excludes allow logging. Sink ownership,
the native metadata-only reader and resource qualification remain open. Existing
compiler profiles still refuse bounded logging; the new L-P01/1 source preview
adds only explicit-deny selection. No runtime logger, capture or endpoint is added.

The [L-R01/1 fixed metadata-reader packet](bounded-logging/metadata-reader/PRD.md)
proposes a concrete BPF prefix/filter, bounded private batch, confinement and
confirmed installed-map handoff. Its [authority decision](../../adr/0030-pflog-metadata-reader-boundary.md)
records the 2026-10-21 adoption of fixed-guardian/confirmed-only/pre-arm semantics.
Actual installed-map authority and complete old-producer exclusion remain
unresolved, and native gates are unrun. A new BPF descriptor alone is not an
installation-generation fence.

## Decisions submitted for review

| Decision | Proposed first profile | Consequence / remaining gate |
|---|---|---|
| Ownership | Explicit whole-host PF ownership on a prepared disposable gateway, routing domain zero; no automatic adoption or coexistence with foreign writers/anchors | Unknown configuration/owner, CARP/pfsync or another routing domain refuses activation; adoption and packaging require their own design |
| Policy | Typed ordered IPv4/IPv6 access, explicit IPv4 source NAT and linked service publishing; static existing interfaces/addresses/routes | No raw PF, DNS expansion, network/daemon changes, NAT64, dynamic address tracking or implicit publication; M3 adds the basic gateway services |
| Existing connections | Every non-no-op apply and recovery disconnects all PF states, with explicit review acknowledgement | Interrupted connections cannot be resurrected by rollback; reload plus state flush is not one atomic operation |
| Recovery | Independently owned guardian, durable journal and fixed 120-second confirmation window | HTTP/Core/Console death cannot cancel it; malformed/uncertain state refuses new applies and requires recovery handling |
| Confirmation | Direct trusted-LAN HTTPS/TCP, TLS 1.3, locally trusted server identity, fresh administrator authentication on a new connection and job-bound proof, followed by explicit confirm | Direction adopted 2026-10-20. Existing sessions, loopback/tunnel/header claims and automated probes alone are insufficient; Core #45 still gates the actual trusted verifier, ingress proof and recovery authority |
| Persistence | Confirmed and boot-persistent policy are published together through one authoritative durable record | No generic “save” step; unsupported storage/boot ordering blocks runtime qualification |

## Delivery order and implementation gates

1. Review this packet and its disruptive state policy. Keep unresolved questions
   below visible; a merged proposal is not a passing native result.
2. Under existing [Core #45](https://github.com/gonz0w/arxwall-core/issues/45),
   qualify the journal, storage durability, guardian lifecycle, trusted fresh-path
   verifier, boot recovery and minimum native write authority in disposable
   fixtures. Submit the exact private protocol/identities/confinement decision
   before implementing the privileged boundary. No network mutation API yet.
3. Under [Core #46](https://github.com/gonz0w/arxwall-core/issues/46), build the
   bounded typed compiler and inspectable preview; native parse and independent
   dual-stack/NAT lowering tests must pass. No live apply merely because parsing
   succeeds.
4. Under [Core #47](https://github.com/gonz0w/arxwall-core/issues/47), connect
   reviewed apply/confirm/status consumers only after the recovery and compiler
   gates. Console/Conformance get their own public-client acceptance. M2 exit
   also requires the applicable M1 baseline; this design work does not waive it.

## Mandatory gates before writable qualification

- Prove the root guardian's fixed operations, identities, socket admission,
  capability ownership, process cleanup and achievable pledge/unveil profile.
  Existing M1 read helpers supply no write authority.
- Choose and qualify a trusted management-path verifier. The current loopback
  development API cannot identify the remote origin of an SSH tunnel. No
  forwarded header, claimed client address or Core boolean is acceptable proof.
- Qualify the adopted admission/commit ordering, sole hardware feeding and
  reset/controller fence when durable work stalls. Core #45 must prove that
  storage cannot keep a failed guardian's watchdog alive and that commit/recovery
  cannot both win. Ambiguous ordering is unknown, never an invented result.
- Prove the durable authoritative record and recovery-first startup on the
  selected OpenBSD/filesystem/boot profile. Until then, reboot recovery is a
  requirement, not a shipped behavior or permission to install a service.

All examples are synthetic. No live fiber gateway, NAS or compute host is adopted,
configured, reloaded or tested by this documentation proposal.
