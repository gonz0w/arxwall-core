# Independent named local service-check consumers

Date: 2026-10-15. Status: Implementation candidate for Conformance #93.
Related: Core's reviewed service-checks v1, ADR 0024, HLTH-001–007 and NTP-10 /
NTP-12 consumer portions; Console ADR 0008 and merged Console PR #32.
M1-002/004/005/006/007/009 and EW-005/009/010/014 apply to this scoped outcome.

The independent map-based decoder, CLI/HTTP clients and HTML oracle import no
Core or Console package or DTO. All 18 public specification vectors are pinned
with source/revision/hash/license provenance. Their timestamps, synchronization
results and failures remain synthetic evidence, never native daemon oracles.

`arxwall-named-check --disposable --core ABS --control ABS --console ABS` owns
unprivileged foreground processes, separate generated credentials and temporary
state on literal loopback. It accepts no operator endpoint, credential, shell,
check target or helper selector. `--native` requires OpenBSD 7.9 AMD64. The
controller refuses root; only VM fixture staging requires root.

| Mandatory stage | Required independent outcome |
|---|---|
| named-unconfigured-core-api-cli-console-and-unknown-service-health | Actual Core without ntpd-status publishes the fixed missing/not-collected/unknown descriptor; API and CLI immutable facts agree, selected full/fragment Console shows Unknown with original interval (read-time as_of may advance), services v1 health/enablement remain unknown |
| named-core-auth-method-body-and-literal-selector-denials | Actual endpoint refuses unauthenticated/wrong/browser credentials, hostile authority, method/body and unknown/encoded/duplicate/empty/paging/probe selectors |
| named-published-vectors-cli-original-bytes-and-one-read | Actual CLI returns one original response including whitespace, correct success/error exits and exactly one authenticated request; valid unsatisfied/missing/stale remains successful reading |
| named-compiled-console-full-fragment-results-freshness-and-times | Compiled Console consumes every published vector, exact result/scope/freshness and separately associated attempt/fact values; identical workspace; old-Core unavailable, pending/expired and invalid selectors without fallback |
| named-compiled-consumer-query-auth-and-refresh-boundaries | Browser session/authority/query and CLI unsupported selectors refuse before named backend reads; shared refresh uses only the fixed existing endpoint |
| named-future-values-escaped-and-never-success | Unknown state/status/result stays uncertain; hostile text escaped and original successful times remain visible |
| named-malformed-evidence-and-generation-mismatch-refused | Contradictory count/descriptor/result/interval/freshness rejected by independent oracle and compiled Console; generation mismatch/offline clear facts without fallback |
| named-owned-product-and-listener-cleanup | Every owned product process exits/reaps and listener can be rebound; temporary credentials/state disposed |

The checker treats CLI byte fidelity separately from semantic validation. CLI
transport success does not qualify an arbitrary report as genuine evidence.
The HTML oracle requires timestamp labels and values in the same definition
pair; an unrelated matching timestamp cannot satisfy it. Negative controls alter
facts, associated times, health wording, generation and scripts. A bounded fuzz
target exercises independent document/HTML assertions.

`make native-named-checks` is a distinct consumer-component profile. It executes
host cross-built pure-Go Core, CLI, Console, checker and complete independent
component tests on the pinned owned OpenBSD guest. This is not native CGo build
qualification. Existing native-read/PF/rule/service/history/forwarding profiles
and their mandatory guards remain separate and unchanged. Their source closure
includes the newly embedded public vectors when those profiles run next.

Every named component Test/Fuzz seed, root-controller refusal and exact eight-stage
public receipt is mandatory. Missing/reordered/duplicate receipt fields, portable
profiles, nonzero exits and changed candidate inputs cannot qualify. Source Git
blobs, binaries and toolchain profiles must be recorded. Before/after config,
PF, forwarding, route-topology and bounded host-canonicalized process-name census
comparisons are required, plus bootstrap-key rejection, owned VM teardown and
immutable base verification. The preparation-only SSH handshake allowance is
15 seconds without retry; normal probe/product budgets remain unchanged.

This profile does not open ntpd's native/helper socket, enable a daemon, change
clock/peer/configuration, contact public NTP or use the live lab. Actual native
ntpd-to-browser success/failure/recovery, synchronized native state, independent
packet forwarding, installed identities/services, sustained resources, browser
engine/no-JS/accessibility/theme/motion behavior and full M1 remain open. HTTP
HTML/fragment assertions do not execute a browser engine.

The [native consumer receipt](../research/M1/named-consumer-conformance-2026-10-15.md)
records the executed signed candidate, strict source-selection repair and
remaining daemon/browser/resource/forwarding/M1 gaps. Historical profiles retain
their original candidates and qualification scope.
