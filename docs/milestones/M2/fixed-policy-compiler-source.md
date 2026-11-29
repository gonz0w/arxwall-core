# Fixed policy compiler: source connection

Status: local source candidate; independent review and native qualification pending.
Refs [Core #45](https://github.com/gonz0w/arxwall-core/issues/45),
[#47](https://github.com/gonz0w/arxwall-core/issues/47),
[#63](https://github.com/gonz0w/arxwall-core/issues/63).

On 2026-10-23 the maintainer adopted the narrow guardian, fixed trusted compiler,
independent direct-LAN administrator confirmation and verifier-only appliance
custody direction, and fresh-only offline commissioning with an explicit initial
policy baseline. This authorizes source implementation only. The administrator's
secret, appliance verifier, installed identities, native operations and deployment
are outside this change.

## Connected behavior

`cmd/arxwall-policy-compiler` is a one-shot stream entry into the existing
`policy.ParseCandidate` and `policy.CompilePublications` implementation. It takes
no arguments. It accepts exactly one bounded policy/facts request on stdin and
emits the actual canonical policy, supplied declared facts, complete PF bytes and
existing canonical compiler review on stdout. There is no compiler-profile
selector, raw-PF request, path, descriptor, command or executable override.
Bounded logging remains refused by this fixed compiler. Existing stock-PF and
deferred #97 limits remain visible in the original review.

`internal/policycompiler.ReadBaseline` is the paired consumer for an offline
installer or a future guardian compiler launcher. It checks the complete frame,
requires the supplied policy to be canonical, parses that policy and runs the
same fixed compiler using the framed declared facts. Exact PF and canonical
review bytes must match. This corroborates the existing policy/facts/compiler/PF
identities by actual compilation, rather than accepting the report's assertions.
Nil output accompanies every readback failure. Returned source/PF/review exports
detach storage; a zero baseline is unavailable. No new policy model or baseline
manifest is introduced.

## Exact private framing

All lengths are unsigned32 big endian; payloads follow in listed order with no
trailing bytes. EOF completes each single request/reply; this is not a persistent
stream protocol. Empty parts, unknown magic/version, oversized lengths, truncated
reads and extra frames refuse. Validate every length before allocating any body.

| Frame | Header | Ordered payloads and byte limits |
|---|---|---|
| Request | `ARXCQ01` + LF, two lengths | existing policy JSON256KiB, existing declared publication facts JSON64KiB |
| Baseline | `ARXCB01` + LF, four lengths | canonical policy256KiB, declared facts64KiB, PF1MiB, canonical review2MiB |

The compiler buffers a complete successful result before its sole output write.
Parsing/lowering failure emits nothing. A short/failed output write is an error
and may leave partial bytes; the consumer must require complete readback and
successful owned producer termination. It must not infer success from a prefix,
checksum or the compiler process merely starting. The command prints only a
fixed refusal message on failure, without supplied policy or native diagnostics.

## Authority still absent

The Baseline type is data. The command is not installed, invoked by the installed
guardian, or admitted by any positive factory. An attacker can compile a coherent
alternative policy; consistency establishes neither its authorization nor that
the appliance is fresh. No epoch, initial commit, producer identity or trusted
installed-policy map is invented from these bytes.

The [fresh initial baseline reader](fresh-baseline-boot-source.md) connects the
first confirmed structural record to boot preparation, without deriving authority
from these compiled bytes. The missing owner is the qualified offline commissioning/guardian launcher. It
must prove the fixed executable and source-input custody, unique fresh-instance
enrollment, explicit initial installed-policy baseline/map and producer lineage,
qualified exclusive ownership and retirement of every old producer, actual native
policy agreement and resource/process/descriptor cleanup. A claimed digest or
client boolean cannot supply those facts. Existing-install adoption/reset remains
deferred. The independent direct-LAN verifier and later installed recovery gates
remain mandatory. No writable path, watchdog/reset, capture, PF operation,
confinement/security change, credential or installer filesystem write is added.

The subsequent [initial storage source](fresh-baseline-writer-source.md) connects
actual Baseline bytes to explicit initial record data and a fixed guarded C
placement transaction. The original-target/compiler handoff still has no positive
provider, and no operational commissioning or installed-map authority is added.

Readback runs the existing source compiler again; it is not an independent proof
of its policy semantics, actual observed topology, executable provenance, native
syntax, PF traffic/state behavior or durable installation. Process deadlines,
confinement, exact caller/executable admission and native resources require that
separate owner. Both installed C admission functions remain constant refusals.

## Source validation

The retained Python-stdlib framing oracle uses existing independently frozen
policy, PF and review literals without invoking Go. Three frozen request/reply
headers and complete frame hashes cover publication, mixed source NAT/publication
and independent IPv6. Tests execute the actual fixed compiler and readback;
all64 existing independent refusal vectors must emit no bytes. Cap-exact source
inputs, invalid/truncated/oversized/trailing frames, stream/write failure,
cross-wired policy/facts, forged identities, altered PF, canonical-policy checks,
immutable/concurrent readback and argument refusal are included. No native fixture
or installed launcher runs. These source tests cannot close M1/M2 acceptance.
