# Independent base-service process observation Test Design

Date: 2026-10-11. Status: Implementation candidate for Conformance #31.
Related: [Core reviewed service packet](https://github.com/gonz0w/arxwall-core/blob/60aff84e2a01012704baa08be0f4529a3689def4/docs/milestones/M1/services/README.md),
[public contract](https://github.com/gonz0w/arxwall-core/blob/60aff84e2a01012704baa08be0f4529a3689def4/docs/contracts/services-v1.md),
[Conformance #31](https://github.com/gonz0w/arxwall-conformance/issues/31).
Traceability: SVC-001–006 / SVC-N01, SVC-A01/A02; M1-001–005, M1-007, M1-009;
EW-005, EW-009, EW-010, EW-014. SVC-N02 sustained budgets remain unqualified.

The checker imports no Core or Console Go package or wire struct. Public vectors
are frozen, synthetic compatibility cases with source/hash/license provenance;
they are never native expected-count oracles. Our C reader independently counts
KERN_PROC accounting names and stopped/zombie states across visible UIDs. Before
and after snapshots must agree with each other and the selected API's twelve
exact rows. The supervisor owns four renamed `relayd` processes, including a
second UID, a stopped process and an unreaped zombie; a fifth executable has a
nonmatching name. Its `relayd` accounting name deliberately does not establish
service identity, enabled configuration or health. Expected counts are 4/1/1;
`unbound` absence is independently checked, without an appliance alarm.

| Required check | Oracle/result |
|---|---|
| services-missing-denied-api-cli | A denied private-jail ps executable before first collection gives missing/null facts, not twelve zeros; selected API and CLI agree |
| services-native-counts-renamed-cross-uid-stopped-zombie-and-absence | Independent before/after KERN_PROC counts equal all twelve cached rows; 4/1/1 controlled matches, nonmatching process excluded, absent optional local name zero, unknown health/enablement |
| services-auth-method-body-and-literal-selector-rejection | Actual endpoint rejects authentication, method/body, name/PID/probe/paging, duplicate/empty/encoded/invalid selectors; CLI rejects paging |
| services-cli-one-original-response | Actual CLI consumes one independent bounded HTTP response, emits identical bytes and makes exactly one request |
| services-stale-timeout-retains-facts-and-pinned-generation | Fixed private-jail timeout gives stale with retained rows/fact times, separate new attempt and bounded collection interval; old generation remains immutable |
| services-stale-malformed-retains-facts-and-pinned-generation | Unfamiliar state text fails the entire attempt; no partial rows or zero substitution |
| services-stale-denied-retains-facts-and-pinned-generation | Permission denial after successful collection retains original facts; API/CLI and old generation agree |
| services-recovery-keeps-prior-generations | Actual ps read recovers the same Core, independently rechecks counts and preserves retained generation |
| services-retained-window-expiration-without-fallback | Sequential public refreshes evict a selection; API and CLI return explicit expiry |
| services-restart-expires-selection | Core restart changes generation namespace and refuses old selection |
| services-owned-core-and-listener-shutdown | Owned product process exits/reaps and its listener is reusable; supervisor reaps all fixture children and checks their names disappear |

`make native-services` uses the pinned disposable OpenBSD 7.9 AMD64 guest. It
composes the existing independent ordinary read/Console and aggregate PF suites,
all mandatory Test/Fuzz seed outcomes, and the new service composition. Core and
CLI are built with native CGo by existing fixture preparation; that infrastructure
supplies builds, not product assertions. Core tests are not the service oracle.
Console/Conformance consumer binaries use pinned Go with CGO_ENABLED=0.

Before the observation baseline, the harness prepares a private chroot on the
root filesystem (the pinned guest mounts `/home` with `nodev`) containing
the actual Core, fixed base reads, copied native libraries and a static ps fixture.
All product and count-reader processes use UID/GID 32767 with no supplementary
groups. The root controller changes only that owned jail's fixed fixture mode and
ps execute permission. Native mode execs the jail copy of the guest's actual ps;
other literal modes inject timeout or malformed output. The guest's `/bin/ps`
is never replaced, chmodded or removed. Jail images, permission, mode, removed
credentials and original ps hashes are rechecked. These fixtures are test-only,
not a product injection selector, installed service or production confinement.

Promotion requires exact three-repository candidate/source closure, every named
native assertion, public aggregate counts, bootstrap-key refusal, preserved
configuration/PF/routes/forwarding/service-name set, VM teardown and immutable
baseline. No keys, raw process records or private streams enter public evidence.
Failure receipts remain private and cannot qualify by omission. Portable race,
fuzz and cross-builds do not establish native support. Full service-to-browser
native integration, appearance/accessibility, sustained population/churn,
RSS/CPU/fd/child budgets, independent packet-forwarding continuity, functional
health/intent, production install and full M1 remain separate outstanding gates.

The [grouped service command failure design](M1-service-command-failures.md)
extends the current profile to seventeen ordered service gates and recovery after
every fault. Earlier eleven-check receipts remain historical evidence only.
