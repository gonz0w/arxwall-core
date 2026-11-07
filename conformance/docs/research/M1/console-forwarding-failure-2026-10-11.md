# Native Console failure and forwarding evidence

Date: 2026-10-11. Result: **scoped pass** for
[issue #39](https://github.com/gonz0w/arxwall-conformance/issues/39).
[Sanitized receipt](console-forwarding-failure-2026-10-11.json) and
[test design](../../testing/M1-console-forwarding-failure.md).
Trace: M1-003/004/005/008/009; AUTH-01, CONTRACT-01, NOCHANGE-01, RESTART-01, BUILD-01.

Actual unprivileged Console was killed with SIGKILL while two original TCP
connections continued through the isolated gateway. Both families opened fresh
connections during the confirmed browser outage and after explicit recovery.
The same native CGo Core process, credential and observation context served
API/CLI facts throughout. Console restart invalidated the retained old session;
fresh login and selected native HTML recovered. All preservation and cleanup
gates passed on the exact candidate below.

## Candidates and native environment

- Core: `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242`.
- Console: `22772925fc12e881f426ada9960ee0156b839521`.
- Conformance executable/fixture candidate: `5ab654df583c9c339348f0785c81e1c7f2dc931d`.
- Clean source trees and selected committed blobs matched before execution;
  every selected byte remained identical after teardown. Revisions, source
  closures, native tool/header and actual binary hashes are in the receipt.
- Three owned disposable OpenBSD 7.9 AMD64 snapshot guests; gateway 4 CPU/4096
  MiB, each peer 2 CPU/1024 MiB; QEMU 11.1.1 on Darwin arm64.
- Pinned native Go 1.27.1 built Core and CLI with CGo enabled. The independent
  controller and Console were freshly cross-built with pinned Go from selected
  source, staged with hash verification and executed natively as nobody.
  Compilation of additional Core lifecycle suites is not their execution.
- Two private UNIX stream data links, separate restricted per-guest loopback
  management, fixed static ARP and ULA/link-local NDP; no external data network,
  bridge/tap or host mount. No product helper or service was installed/enabled.

## Actual Console and Core behavior

The four-stage receipt verifies distinct exclusive credential initialization,
actual Console form login/session, exact selected native generation in HTML,
unauthenticated denial, authenticated native API/CLI facts and an independent
kernel interface name/index oracle. It kills only the owned Console, reaps an
exit explicitly caused by SIGKILL, proves listener release and browser failure,
and checks the same Core process/credential/context through native API/CLI.

Each family's outage burst completes before restart while both established
streams remain active. The same Console binary/listener/credential then restarts
against the existing Core. The retained session is refused, fresh login creates
a distinct session, selected native HTML recovers, and explicit old-cookie replay
remains refused after that login. Native Core observations are checked again.
After all traffic, clean owned Console/Core exits, listener release, private
state removal and a bounded zero-exit controller with no extra output are required.

Acknowledgments travel over the existing controller channel. No additional
readiness SSH handshake or automatic partial-stream retry is used. The fault
execution marker becomes true only after the validated killed acknowledgment.
This uses actual HTTP forms and HTML checks; no real-browser UI test ran here.

## Independent traffic and preservation

| Traffic | Connections | Exact echoes | Elapsed ms | Maximum echo ms |
|---|---:|---:|---:|---:|
| Established IPv4 | 1 | 1800 | 198079 | 64 |
| Established IPv6 | 1 | 1800 | 198176 | 154 |
| Fresh IPv4 during Console outage | 32 | 32 | 1925 | 4 |
| Fresh IPv6 during Console outage | 32 | 32 | 1922 | 3 |
| Fresh IPv4 after recovery | 32 | 32 | 1919 | 3 |
| Fresh IPv6 after recovery | 32 | 32 | 1976 | 11 |

Both original connections acknowledge their first exact echo before baseline
acquisition. All outage and recovery bursts overlap both streams. The separate
fixed Console profile requires 1800 echoes on one connection per family and a
180–240 second native window. Its owned server alarm is 600 seconds, stream
channel deadline 270 seconds and independent controller deadline six minutes.
Per-connect/per-echo three-second limits remain unchanged. Ordinary peer/Core
profiles still require 600 echoes and their original deadlines; their historical
receipts do not certify the changed Console fixture.

All ten pre-baseline negative/recovery controls pass: actual deny-port listeners
answer locally but gateway PF blocks their connections; disabling each
forwarding family independently blocks its otherwise allowed connection while
management remains available, and restoration recovers the exact echo. Expected
connection failure is retained as such, never presented as missing or successful
traffic.

PF-version repeated reads are stable at 3.
An identical-rules reload before baseline changes the main-ruleset version to
4 while text/checksum remain equal.
That version remains unchanged across the Console fault, recovery, traffic and
owned process cleanup. All 21 configuration/PF text/checksum/forwarding/route/
enabled-service/fixture comparisons pass. Route equality still excludes only
volatile Ref/Use counters; it retains address, gateway, flags, MTU, priority,
interface and row order. Raw snapshot hashes remain recorded.

The owned peer server, all three VMs and management listeners stop. Old bootstrap
keys are refused. The immutable image hash and all selected source bytes remain
unchanged. Credentials, cookies, private inventories, PIDs, paths and raw SSH or
network diagnostics stay in ignored private receipts.

## Failed attempts and fixture correction

- `fd19a25513750f9bec942f26da8d14cf0a6c4f72`: refused stream overlap after
  baseline acquisition, before any Console fault. Native login, selected HTML,
  API/CLI and pre-baseline controls passed. The original short profile was too
  small for this expanded experiment; the separately bounded 1800-echo profile
  retains readiness, exact counts, per-echo limits and overlap requirements.
- `fce40bdba4950211d31796cf0db1d25e8b78484d`: actual Console kill/recovery,
  session invalidation, both full streams and every fresh burst passed, but
  destination route preservation failed (20/21 comparisons passed). The later
  private cache diagnostic showed an incomplete IPv6 gateway. Raw baseline route
  bytes were not retained, so this does not prove the exact changed row or cause.
- `7c1174f0c4b3514d7d63f22e493061aa88ef6898`: the new permanent-cache check
  refused preparation before build/fault. A source ULA gateway had an expired
  lifetime immediately after a successful setter. The link-local entry was
  permanent; setter success alone was insufficient.
- `57de891a66a1f9d252fca9c1e4b904c0ed1df08e`: a bounded preparation command
  failed while recreating a source neighbour already referenced by its route.
  No Console fault ran. This result does not establish an OpenBSD kernel defect.
- `f6e8f70402afd73e00e4173baabf4b2755d97e3e`: corrected preparation, native
  build and PF/forwarding controls passed; all IPv6 neighbours remained permanent.
  A redundant pre-baseline static ARP setter failed with File exists. No Console
  fault ran.
- `5ab654df583c9c339348f0785c81e1c7f2dc931d`: all declared gates passed on fresh guests after
  verifying permanent ULA and scoped link-local cache entries before adding
  opposite-subnet routes, and checking those entries read-only after forwarding-off
  controls and before baseline. No redundant setter, neighbour deletion, cache flush, ignored
  command error, retry or in-window neighbour mutation was added. The full route
  comparator was preserved; exact captured failing route bytes now stay private.

Every failed attempt retained its receipt and passed VM/listener/image/source
cleanup. Those failures remain unqualified even where individual assertions
passed. The final run establishes the corrected fixture's scoped result; it
cannot retroactively establish the exact earlier route failure's cause.

## Local validation and limits

`make check lint test secrets go-check`, 41 Python regressions, normal/pure-Go Go
contracts, vet and required OpenBSD cross-builds passed. Go race checks and all
five existing public-contract fuzz targets passed with the implementation.
Later changes affect the controller timeout and fixed peer/neighbor fixture;
regressions reject short/invalid stream receipts, incomplete scope/assertions,
missing family traffic, expired overlap, skipped session denial and incomplete
or changed preservation. A disposable host loopback process/session probe also
passed with native-fact checks disabled; it is not native or forwarding evidence.

This evidence-only follow-up changes no selected executable input. Candidate
byte equality is checked again before review readiness. Historical Core-kill evidence
remains bound to its original candidate. Helper failure, real-browser keyboard/
no-JS/accessibility, dynamic discovery, NAT/VPN, all PF anchors/tables/states,
installed service confinement, a kill inside a collector syscall, hardware
throughput and full M1 acceptance remain open. Emulated timings prove bounded
exchanges, not appliance performance. Parent #16 remains open. No live lab system
or appliance was touched.
