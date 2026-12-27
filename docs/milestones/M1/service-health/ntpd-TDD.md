# ntpd reader, cache and public contract Test Design

Status: Design reviewed in [Core PR83](https://github.com/gonz0w/arxwall-core/pull/83) (merged 2026-10-15). Runtime/native qualification is separate. Date: 2026-10-15.
Related: [ADR 0024](../../../adr/0024-ntpd-status-read-boundary.md) and
[service checks v1](../../../contracts/service-checks-v1.md). Tracks Core #42,
HLTH-001–007 and HLTH-D01.
The [cross-service Test Design](TDD.md) and broad M1 gates remain applicable.

This packet groups the complete proposed helper/client/cache/API/CLI delivery.
Do not create a PR or issue per vector. The design review itself executed no
case below. Runtime evidence must separately name its actual source candidate.
Prior [PR81](../../../research/M1/ntpd-authority-research-2026-10-15.md) and
[PR82](../../../research/M1/ntpd-status-protocol-research-2026-10-15.md) receipts
retain their exact signed candidates and partial research scope. In particular,
PR82's one-shot stdio observer at UID 65534 does not qualify the new UID 32764,
stdio/unix admission loop or kernel FD policy. Native synchronized state and
unseen formatter branches remain unexecuted historical gaps.

| ID | Exercise and independent oracle | Required result |
|---|---|---|
| NTP-01 startup | Actual static base-C PIE and valid no-argument startup; extra/unknown args; non-root/set-ID entry; unexpected profile; inherited FDs/groups/signals; unsafe/symlink/writable ancestors, wrong native/socket/image metadata, existing helper endpoint | Invalid startup refuses before native request/admission; valid startup has exact release/header/image hashes, bounds and complete descriptor/identity evidence. Failed setup retains its endpoint if already created; no implicit cleanup/retry. |
| NTP-02 authority | Root connect/bind followed by independently observed six IDs 32764, groups zero, locked empty unveil, exact pledge; actual Core at 65534 | No accept/request before permanent drop; Core sees expected bind-time 0/0 credentials, never uses them as proof of current root. Native getpeereid corroborates caller admission. Account sharing or unknown ancestry fails qualification. |
| NTP-03 confinement | Owned probes attempt regain root, fork/exec, pathname open/connect/bind, clock/network/PF writes, send/receive one actually sent right | Kernel refusal or bounded helper death; no native write, accepted right, helper replacement or raw descriptor into Core. Corroborate actual sender send outcome separately from receive outcome; infeasible kernel send is not delivery evidence. No extra promise to make tests pass. |
| NTP-04 request admission | Wrong UID and wrong GID; empty, unknown/version/reserved/extra/truncated frames, missing EOF, slow bytes, duplicate request, rights and MSG_CTRUNC; serial and mixed concurrent callers | Peer check before data; exact eight bytes plus EOF before any native request. One active accepted client, finite deadlines, no descriptor leak. Unauthorized/invalid requests consume no native token. Check actual native request count using an owned endpoint fixture. |
| NTP-05 valid/native | Independent release-pinned observer and fixed utility bracket the running disposable daemon around multiple serial helper reads; corroborate same native channel/lifetime | Exact public unsatisfied result for observed unsynchronized state; no native text/extra facts. Obtain native synchronized evidence only if already present; otherwise record unexecuted and retain synthetic branch coverage separately. No daemon enable/time/peer configuration or public network contact. |
| NTP-06 daemon transport | Owned fixed endpoint emits valid synced/unsynced frames, boundary values/padding, wrong type/length/peer/PID, FD_MARK/actual rights, non-finite/overflow/inconsistent fields, truncation, extra/duplicate/unsolicited frames, EOF, stall | Complete validated reply only; padding discarded; no partial result. Fault after native request exits helper and closes control/listener; no resync/reconnect/next dispatch. Queued extra detection does not claim malicious-daemon replay protection. Test fragmented reads/writes and EINTR within the original deadline. |
| NTP-07 client and rate | Fake helper peer/unsafe path, 8-byte response boundaries and EOF, busy outcome, unknown/overlong/malformed/rights replies, disconnect before/during/after native I/O; exact monotonic one-second rate boundaries | No accepted fact without exact reply/EOF. ADR error map, no stderr inference or hidden retry. Burst one; busy touches no native socket and maps native-error. Mid-read client loss finishes/discards valid native reply within 750 ms or helper stops. |
| NTP-08 lifecycle | SIGTERM/SIGINT idle/active, owned helper SIGKILL, daemon channel loss, root namespace replacement; stale socket restart and explicit fixture recovery | No children or root resident process; owned process reaped, complete native descriptor/capability closure. Existing endpoint refuses restart; unknown survivors refuse reconciliation. Same Core stays available with missing/stale facts, then recovers only after explicit root fixture restart. No discovered PID becomes signal authority. |
| NTP-09 scheduling/cache | Health first, total 15-second deadline, 1-second client and 750 ms helper budgets, inventory/PF/rules delay/failure, cancellation, concurrent refresh/read, exact 30-second freshness and eight-generation eviction | One shared collector; health failure permits remaining checks; no work starts after exhausted deadline. Late sections become timeout rather than invented success. Exact original intervals/deep-copy ownership/pinned generation; stale satisfied and stale unsatisfied retained; first failure unknown; shutdown discards candidate facts. |
| NTP-10 public compatibility | Independent JSON client and CLI consume every vector, real generated success/failure/recovery/pinned case, old/new Core pairing, selectors/authority/body/method rejection | Exact new resource and error precedence; no changes to summary/status/services v1; both existing health/enabled stay unknown. Valid unsatisfied/missing/stale 200 is successful CLI read. Old 404 is unavailable, never native fallback. Native work count unchanged by GET/CLI traffic. |
| NTP-11 preservation | Independent configuration/drift/PF/routes/service metadata and fixed IPv4/IPv6 established/fresh forwarding before/during/after success/fault/helper death/recovery | No observer-induced change or forwarding interruption. Preserve failed attempts. Do not alter real time, daemon state, socket permissions or live lab systems to obtain success. Root fixture socket setup/removal is declared before/after the measured windows. |
| NTP-12 resource/consumer | Idle/refresh/cached-read load, actual maximum FDs, fixed application buffers, native CPU/RSS and API p95; Console full/fragment/no-JS/keyboard/light-dark/narrow/reduced-motion/screen-reader review | Numeric measurements at identified profiles; actual no-root steady state and no children. Rate caps do not qualify connect-flood availability. Predicate/time/status/freshness accessible without generic green health; independent Conformance and Console PRs required. |

For NTP-07 and NTP-09, model an expired parent deadline before its timer
delivers cancellation. Require timeout at client entry and on an established
test connection without invoking the peer lookup. Cancel during a successful
peer lookup and require cancellation, no clock fact and EOF without request
bytes at the other end of the synthetic socket.

Owned fake endpoints use separately built fixed fixture images with recorded
hashes. Production images accept no test mode, endpoint override, environment
switch or dynamic target. A fixture result cannot qualify the real daemon.

Portable implementation gates: parser properties, retained synthetic frame seeds,
bounded fuzz, race/cache/contract/CLI tests plus foundation `make check lint test
secrets go-check`. Use an independent native decoder/oracle, not the Core parser
or its expected output. Native acceptance must bind full signed actual executed
Core/Conformance/Console candidates and selected source/header/image/tool inputs,
all failed/skipped cases, bootstrap refusal, preservation, owned VM teardown and
base integrity. Later evidence-only heads must verify selected blobs unchanged;
a merge SHA is not a new executed candidate.

The intended runtime PR delivers implementation, fault handling and relevant
native evidence together. If a selected boundary fails, keep unknown behavior and
bring the changed decision back for review rather than broadening authority in
implementation. A completed ntpd component still leaves other service predicates,
configured intent, packaged identities/startup, independent consumer acceptance,
actual hardware resource goals and full M1 open.

## Scoped runtime checkpoint

[Core PR #84](https://github.com/gonz0w/arxwall-core/pull/84) implements the
reviewed reader/client/cache/API/CLI boundary together. The [native component
receipt](../../../research/M1/ntpd-status-component-2026-10-15.md) records the exact executed
signed candidate, passing selected cases, four unqualified earlier attempts and
explicit gaps. This does not complete every Test Design row, independent
Conformance/Console, installed-service/forwarding/resource qualification or M1.
