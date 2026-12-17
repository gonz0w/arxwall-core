# M2 Test Design

Status: **Proposed obligations; every case below is unexecuted by this packet.**
Date: 2026-10-16. [PRD](PRD.md), [EDD](EDD.md),
[policy v1](../../contracts/policy-v1.md), [change plans v1](../../contracts/change-plans-v1.md).

For C-DRIFT and C-AUTHORITY, exercise the
[confirmed policy read](../../contracts/planning-authority-v1.md) with IDLE
and READY replies, different candidate and confirmed revisions, sequence zero
and the unsigned maximum. Refuse mismatched bindings, ancillary data and
incomplete or extended frames. Check credential isolation, default route
absence and shared capacity. Hold a socket response open and cancel the
read. Refuse a non-root peer before writing a request.

For the [installed reader](../../../tools/installed-planning/authority_openbsd_test.go),
compare the exact HTTP response with the selected generation manifest on a
disposable commissioned guest. Run as the dedicated role and exercise
missing and writable profiles, ineligible identities and simultaneous reads.
Check the selector, live PF rules and watchdog before and after. Require
listener release and a successful read after pressure. Test stale submission
separately when the authenticated planning operation is available.

For #47 and #140, on an isolated commissioned clone, stage a fresh LAN
certificate. Reject a malformed address, duplicate stage, wrong IP and
mismatched package pins. Verify the signed package, separate issuer and
current clocks. Start only the change service at boot. Run
`/bin/ksh tools/installed-planning/check-packaged.sh --isolated-changes`
from the test checkout on an idle guest. Require a match to the selected
epoch, sequence and revision before and after worker replacement under
the same supervisor. Refuse both read credentials at the change endpoint.

For C-REPLAY and C-CONSUMER, exercise the [guardian intent test](../../../native/guardian/tests/review-withdraw-test.c)
on an isolated OpenBSD 8.0 amd64 guest. Compile with
`cc -std=c11 -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections -Wl,--gc-sections native/guardian/tests/review-withdraw-test.c -o review-test`
in a disposable checkout. Run `./review-test`. The test intercepts the
install and dispatcher boundaries. Exercise the separate
[install/store fixture](../../../native/guardian/tests/install-v2-test.c)
in `attempt-state` mode for key reuse and new plan admission. Test
lost replies, substitute IDs and handoff races through Core and Console.
On an installed candidate withdraw a ready plan before LAN handoff.
Verify unchanged persistent selection, PF and watchdog, no LAN review
and refusal from an older tab. Require a fresh plan to be accepted.

Use Console to review a real candidate. Authenticate from an independent
TLS peer with the expected address, issuer and leaf. Confirm on a new
connection, save the committed identity and PF digest, then power the VM
off. Boot the retained disk in a fresh VM process. Before manual service
starts, require the confirmed terminal, commit, sequence and rules,
a released watchdog and a fresh authority match via
`--isolated-changes-reboot`. Use a new Console login. Withhold confirmation
for a second change and check the retained rules again after recovery.
Neither a timer nor a browser status substitutes for the disk and PF checks.

For packaged startup on a disposable commissioned guest, verify the
signature and installed package, then check that installation alone creates
no profile or listener. Refuse startup before provisioning, wrong roles,
extra arguments, duplicate setup, writable inputs and verifier reuse.
[Exercise the installed executable](../../../tools/installed-planning/check-packaged.sh)
under its dedicated account. Require separate credentials, the exact
manifest tuple, clean signal shutdown and immediate restart. Repeat after
cold boot with the original credentials, a fresh epoch and the same policy.
Compare the selector, PF rules and watchdog before and after each session.

Repeat with the service explicitly enabled on the disposable guest.
Verify the role and parent of the worker, kill only that worker and
require a new PID under the same supervisor with a matching read.
Test cancellation and the finite restart budget separately. Refuse
active, unauthorized, malformed and interrupted rotation. Stop, rotate,
verify unchanged principal and mode, then require 401 for both old
tokens and exact reads using the replacements. Cold boot with no manual
start and compare the retained credentials and the new guardian epoch.
Check that loss of the supervisor closes the listener. Restart, read,
stop and disable. Check selector, PF and watchdog within each boot.

For the [offline drafting path](../../engineering/firewall-drafts.md), test
P-INPUT and P-CANON with malformed and oversized documents, stable IDs,
ordered moves, disabled rules and linked publication references. Verify that
refused edits emit no candidate. Exercise the guest CLI before
Core initialization and compare ordered snapshots using synthetic data.

For P-EXPOSURE, compare each displayed mapping with the independent
publication vectors, including shared allows, exclusions, revisions, coverage
gaps and source NAT alone. Verify that every refusal leaves stdout empty.
In the guest, check the translated port and source restriction, then declare
a conflicting listener and require failure without a report.

For the offline portion of P-FLOW, P-IPV6 and P-NAT, query the same
LAN-to-DMZ request before insertion, after insertion, after disabling and
after moving the exception. Check the first match, later matches, reverse
initiation, service boundaries, IPv4 and IPv6 echo, post-translation port
and source NAT only on the winning allow. Verify exact and excessive
document sizes, invalid addresses, exclusions and missing routes with no
rules. Every refusal must return no decision. Exercise the unprivileged CLI
before Core initialization in the guest. Keep independent packet tests,
state and recovery qualification separate.

| Case | Exercise and independent expected result |
|---|---|
| P-INPUT | Duplicate/unknown keys, invalid UTF-8/surrogates, oversized arrays/strings/body, CIDR/port/family mismatch, dangling/repeated IDs, raw PF/path/shell/DNS selectors: reject before native access |
| P-CANON | Reordered object fields/set-like objects, equivalent canonical inputs, ordered-rule swaps, hostile Unicode and repeated identical policy under a new authority sequence: exact identity vectors; no ABA replay |
| P-LOWER | Deterministic artifact/labels, maximum expansion, native parse refusal, translated versus original tuples, optimizer/control-rule order and unsupported profile: bounded refusal or independently correct compiled behavior |
| P-FLOW | Independent WAN/LAN/DMZ/source/destination and separate management path: fresh/established TCP, UDP and required diagnostics in both families; deny default and exact permitted replies, no reverse-initiation inference |
| P-IPV6 | Required neighbour/router/error/PMTU behavior versus spoofing, unsolicited WAN and alternate-family bypass: exact stock-PF control profile and visible deferred stronger guarantees, no “drop all ICMPv6” shortcut |
| P-NAT | IPv4 outbound SNAT and linked inbound publication, port/protocol/source restrictions, conflicting mappings/listeners, missing authorization, translated destination mismatch; IPv6 filter independence and explicit rejection of unsupported translation/reflection |
| P-EXPOSURE | Every publication lists original/translated tuple and rule identity; no NAT-only implicit pass, hidden exposure, omitted warning or invented zero when analysis fails |
| C-DRIFT | Change desired/confirmed sequence, boot epoch, same-byte reload/native generation, tables/options, interface identity/address/route, compiler/hash or ownership: stale plan refused before mutation |
| C-RACE | Concurrent apply, confirmation versus expiry, external writer before/during each stage, inode replacement, symlink/link/permission changes: no double activation, no automatic adoption or false confirmation |
| C-JOURNAL | Interrupted/short writes and every sync/rename/namespace publication boundary, unknown schema/hash/missing bundle: no mutation before proven durable arming; authoritative confirmed commit defines crash outcome |
| C-FAULT | Kill Core/Console/client/compiler/guardian at every named state and before/after PF commit/state clear; lose acknowledgement or native exit evidence: independent recovery or explicit recovery-failed, never guessed success |
| C-REPLAY | Duplicate key/same body returns same job; key reuse/different body conflicts; stale proof/old epoch/old candidate/consumed nonce/expired plan/late confirmation rejected without restarting timer |
| C-STATES | Existing IPv4/IPv6 and NAT sessions on apply and recovery; flood state creation during reload/clear interval; acknowledge expected disconnection; verify revoked fresh access and no claim of restored sessions |
| C-PATH | New connection through exact planned management profile, old SSH/HTTP/TLS reuse, loopback/local-origin substitution, forged forwarded headers, wrong family/peer/path, missing verifier and observer loss: only trusted fresh evidence qualifies |
| C-CONFIRM | Explicit authenticated confirm plus correct fresh proof admitted before deadline; probe alone, old session, auto-confirm and admission extension fail. Timely admitted settlement may finish afterward without competing rollback; admission is not success. Qualified watchdog/reset/boot resolves guardian death/unknown storage; restart never grants a fresh lease |
| C-STORAGE | ENOSPC/short read/sync failure/read-only/unavailable filesystem at each stage; retain previous confirmed artifacts, block unsafe applies, report uncertainty instead of advancing persistent identity |
| C-BOOT | Reboot after each durable state, partial commit and corrupted/missing journal; confirmed policy resolves before managed startup, unconfirmed intent never gets a fresh lease; actual local recovery path exercised |
| C-STATUS | Active, confirmed, persistent, observed and unknown fields remain distinct across every failure/recovery; a lost response reads same job, never submits replacement work |
| C-CONSUMER | Independent JSON/CLI/full-page/no-JS/HTMX users see identical plan/acknowledgements/job; CSRF/Host/Origin/session/credential rejection, bounded hostile text, transport loss and expiry without current fallback |
| C-AUTHORITY | Actual peer admission, fixed-operation request limits, malformed/ancillary/slow requests, permanent drop where possible, watchdog independence and full owned child/capability cleanup; exact native privileges and failures recorded |

## Levels and release boundaries

Before mutation, publish independent canonical policy, compiler and state-machine
vectors and the reviewed guardian/private-verifier boundary. Unit/property/fuzz
and race tests cover parser/canonicalization, state transitions, cache/idempotency
and concurrent expiry/confirmation. Public client oracles do not import product
compiler/DTO arithmetic or accept the product's own “safe” boolean as evidence.

Native OpenBSD 7.9 AMD64 qualification uses disposable gateway/source/destination/
management peers. Bind exact signed Core/Console/Conformance candidates and all
source/artifact/header/tool/storage-profile hashes. Independently observe native
PF version/rules, states, both packet tuples and fresh/established per-family
traffic around every injection. Fixture management must not share the path being
proved safe. Record the non-atomic PF/state interval; do not infer network safety
from syntax success or a mock journal.

Real reboot/power-loss-equivalent storage tests, guardian restart/clock adjustment,
disk and native failure injection are required for their claims. Process kill is
not proof of storage power-loss durability. Existing M1 no-change receipts cannot
qualify mutation or installed boot recovery; VM flows cannot qualify hardware
throughput. Keep all failed, skipped and unresolved cases at their actual sources.

The [recovery ordering model](recovery-ordering-model.md) executes bounded
synthetic specification research for the C-JOURNAL/FAULT/CONFIRM/STORAGE/BOOT/STATUS
ordering obligations. It assumes an indivisible durable arbiter and deliberately
rejects unsafe alternatives. It does not execute or complete those native cases.

Run each changed repository's foundation/Go gates, with relevant race/fuzz/native/
browser cases before runtime claims. Scope each implementation PR to one coherent
reviewable outcome under the existing #45/#46/#47 ownership, not one issue per
fault. Leave full M1/M2 acceptance open until maintainer review of all applicable
requirements. Never run a change/recovery experiment on the live lab gateway,
NAS or compute services.
