# ADR 0024: permanently dropped ntpd status reader

Status: Design reviewed in [Core PR83](https://github.com/gonz0w/arxwall-core/pull/83) (merged 2026-10-15). Runtime/native qualification is separate. Date: 2026-10-15.
Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42).
Related: [health requirements](../milestones/M1/service-health/README.md),
[public contract](../contracts/service-checks-v1.md),
[implementation Test Design](../milestones/M1/service-health/ntpd-TDD.md).

## Decision and evidence limit

Select a separate first-party base-C foreground reader for exactly one named
predicate: `ntpd.clock-synchronized`. It opens the existing fixed ntpd control
connection at privileged startup, permanently drops privilege, then serially
answers bounded requests from Core. The control descriptor and native decoder
remain inside C. Core, CLI and Console receive only a typed synchronization bit.
No other service, PF capability, command execution or installed service follows.

[PR81 authority evidence](../research/M1/ntpd-authority-research-2026-10-15.md)
showed the tested non-root collector cannot use the fixed utility directly.
[PR82 protocol evidence](../research/M1/ntpd-status-protocol-research-2026-10-15.md)
showed one status exchange after root connect, permanent drop and stdio pledge,
with independent unsynchronized agreement. It did not qualify this persistent
admission loop, its different dedicated identity, recovery, or product contract.
This decision selects their design, not their successful execution.

## Startup, identities and trusted namespace

The proposed development executable is `/usr/libexec/arxwall-ntpd-status`:
root:root, single-link regular mode 0555, built as a static base-libc C PIE.
It takes no arguments, reads no caller environment, and refuses set-ID entry,
non-root real/effective/saved IDs, or profiles other than OpenBSD 7.9 AMD64.
Release ABI/header pins and the exact built image belong to qualification;
uname alone does not attest daemon provenance or errata compatibility.
Root-owned non-writable ancestors, the running image and the operator's root
namespace are trusted throughout startup. No hostile-root containment is claimed.

Startup has one three-second monotonic budget. Close inherited descriptors above
stderr; neutralize stdin/stdout/stderr with `/dev/null`, clear supplementary
groups, reset signal state, ignore SIGPIPE, disable core dumps and set hard
NOFILE 16 and DATA 8 MiB before dropping privilege. Use fixed buffers totaling
at most 8 KiB for application protocol data; these limits are proposed controls,
not measured process RSS or the combined M1 performance result.

Open only the fixed `/var/run/ntpd.sock` control endpoint after no-follow checks
of root-owned non-writable `/`, `/var`, `/var/run`; require root:root socket,
mode 0660, single link, and matching device/inode/type/owner/mode before and after
bounded connect. Require kernel peer UID/GID 0/0 as observed on the release
fixture. A credential pair establishes neither executable identity nor immunity
to replacement by root. Do not send a native request at this stage.

The operator supplies `/var/run/arxwall-ntpd-status`, root:65534 mode 0710,
under safe ancestors. Refuse any existing `read.sock`, including stale sockets;
never unlink or adopt it. Bind a root:65534 mode 0660 Unix stream with backlog
eight relative to the held directory, validate its exact created identity, and
close all directory handles. Hold only neutral stdio, control and listener FDs.

Permanently set real/effective/saved UID and GID to **32764**, groups empty,
distinct from Core's **65534** and the PF worker's **32765**. The disposable
fixture must establish this exclusive identity is unused; packaged account
allocation remains separate. Verify all six IDs and empty groups, lock an empty
unveil and pledge `stdio unix`, with no `id`, `exec`, `proc`, `inet`, `sendfd` or
`recvfd`. Only then listen/accept or send a status request. No fork, subprocess,
root parent, reconnect loop or retained pathname/directory authority is selected.
The `unix` promise permits socket operations; the empty filesystem view and
absence of descriptor transfer are essential additional restrictions, requiring
actual native tests. See the release [pledge](https://man.openbsd.org/OpenBSD-7.9/pledge.2)
and [unveil](https://man.openbsd.org/OpenBSD-7.9/unveil.2) manuals.

Core verifies the helper's root-owned fixed socket namespace and kernel peer
UID/GID **0/0**, reflecting the socket's privileged bind, not a claim that the
answering process remains root. Do not expect peer credentials to prove the
later drop; native qualification must independently establish bind credentials
and runtime IDs on this exact target. The current upstream
[Unix-domain implementation](https://github.com/openbsd/src/blob/master/sys/kern/uipc_usrreq.c)
is a lead for bind-time credential behavior, not release-pinned evidence.
Unexpected credentials fail closed; never relax them to make a test pass.

## Caller admission and private wire

Core's fixed client is enabled only by proposed boolean startup `--ntpd-status`;
it accepts no helper path/identity or native target option. On supported native
builds, enabling it requires the existing development Core identity UID/GID
65534, empty groups and native caller-identity support; wrong identity is a
startup error. Other OS/build profiles wire an unsupported collector and never
open the endpoint. Ordinary unconfigured Core
remains usable and reports not-collected through the new cached resource.
Core never launches or signals this helper.

The helper accepts one connection at a time. Before receiving any data, verify
kernel caller UID/GID 65534/65534; close wrong peers immediately. Same-identity
processes share this authority; peer credentials do not identify a particular
Core binary. There is no application queue. Rate-limit native reads to one per
second, burst one, using monotonic time; an admitted exact request exceeding
that rate receives the bounded busy response without touching ntpd. Wrong
peers and invalid requests cannot consume the native-read token. This protects
native request rate, not CPU availability under an unlimited local connect flood.

Each client connection carries exactly one eight-byte request followed by client
write shutdown; require EOF within the same budget before touching ntpd. Read
with bounded recvmsg to detect ancillary/truncation, not a plain read that hides
rights. Reject extra/unknown bytes, missing EOF and all ancillary data. Kernel
denial of rights under pledge may terminate the helper: that is an acceptable
fail-stop refusal, never a successful descriptor-receive claim. Core also rejects
all response ancillary data/truncation and closes any installed rights without
using them. No descriptor may enter Core's application model.

| Frame | Exact bytes, in transmission order |
|---|---|
| Request, 8 bytes | ASCII `AXNT`, version byte 1, operation byte 1, two zero reserved bytes |
| Response, 8 bytes then server EOF | ASCII `AXNS`, version byte 1, outcome byte, two zero reserved bytes |

Response outcome 0 means complete valid unsynchronized report; 1 means complete
valid synchronized report; 2 means rate busy with no native read. No other value,
field, text, length or version is accepted. Busy is a collection failure, never
unsynchronized. No response is sent for a malformed request or incomplete native
read. The client accepts a fact only after exact response plus EOF; it cannot
infer success from a prefix. Native control framing is never this public/private
frame and cannot be proxied or reflected.

The retained native socket is not a kernel-enforced read-only descriptor. The
fixed-opcode C implementation and the reviewed release's control dispatcher are
part of the trusted boundary; pledge does not filter operation bytes written on
an already open socket. A compromised decoder can falsify its result or use
other operations that daemon channel accepts. Permanent drop limits surrounding
OS authority, not that channel's protocol capability. Keep this small decoder
separate, require strict frame/fuzz review, and re-review changed native releases.


## Native operation and fail-stop lifecycle

For each admitted request, issue only release-pinned `IMSG_CTL_SHOW_STATUS` (10),
without payload/rights/peer ID, using the helper's own PID. Validate the 16-byte
imsg header and complete 48-byte status structure with the PR82 range/count/
finite-number checks, reject FD_MARK, ancillary data, unknown type/size and
queued extra bytes, and discard padding and all facts except synced. Compile-time
ABI assertions and runtime profile checks refuse unknown layouts; no format
guessing, ntpctl fallback, configuration read or network/time operation is allowed.

The native socket is persistent: do not require ntpd EOF or pipeline requests.
Check for unexpected queued data before sending and after a complete reply.
There is no request nonce in this release protocol. Serial reads and queue checks
do not prove freshness against a malicious authenticated daemon's delayed replay;
the named predicate trusts its ordered status reports, not independent clock
accuracy. Root-owned namespace checks do not authenticate a hostile root daemon.

One accepted authorized connection has a **750 ms** total monotonic deadline
covering request EOF, native exchange and bounded reply/close; no phase resets
it. Wrong frames close that client without a native read. Once a native request
has begun, complete and validate it within that same budget even if the client
disconnects, then discard its result. Timeout, native EOF/error, malformed data,
unexpected rights or ambiguous stream alignment closes both sockets and exits;
never drain/resynchronize, reconnect or accept another client on that channel.
Client write failure after a fully validated reply need not poison the native
stream, but produces no accepted fact for that client.

SIGTERM/SIGINT request bounded exit, including idle poll wakeup; kernel closes
every FD on process death. There are no children to discover, kill or reap.
An owning disposable launcher may signal/reap only its actual child handle.
Socket inode retention is the restart interlock: a fresh root invocation refuses
any existing endpoint. An operator must first establish the old owned process is
reaped and all capabilities closed, validate the exact dead socket and directory,
then explicitly remove only that socket and start the same validated image.
Unknown ownership/survivors refuse recovery. No automatic unlink, persistent
dispatch journal, product reset API, rc.d integration or root service manager is
added; packaging/reboot recovery remains later work.

## Scheduler, errors and alternatives

One health read runs first in the existing single collection, bounded by the
earlier of the generation's deadline and a **one-second** client deadline. Keep
the 10-second interval, 15-second total generation budget, eight retained
generations and existing refresh coalescing. Then run existing inventory, PF and
rules in their current order with the remaining budget; each command remains
capped at three seconds. A health failure does not abort remaining sections.
An exhausted generation starts no further native work and records timeout for
unattempted sections. Shutdown cancellation discards in-flight candidate facts
as today. Later checks can starve under combined worst-case failures; test and
expose those timeouts rather than promising fair success for every section.

For this client: unconfigured = not-collected; unsupported build/profile =
unsupported; kernel EACCES/EPERM, unsafe namespace or unexpected peer =
permission-denied; local deadline = timeout; invalid private frame/ancillary =
malformed-output; oversized private reply = limit-exceeded; EOF/refused/absent
helper, busy or other native/transport failure = native-error; cancellation =
canceled. Never classify from stderr. Internal native failures without a complete
private error frame intentionally collapse to native-error, even if their cause
was a malformed daemon reply. The contract preserves prior facts or missing
without inventing more precise causes. No retry occurs inside a generation.

A fixed privileged ntpctl runner would retain broader execution and text parsing
authority. A persistent root reconnecting broker would enlarge the ongoing
privilege boundary. Neither is selected. A wholly unprivileged fixed utility is
denied on the tested profile. The selected reader sacrifices automatic recovery
for a permanent drop and no privileged children. If native qualification of the
new loop/confinement/identity fails, keep the check unavailable and amend this
decision through review; do not add promises, groups, privileged parents or
descriptor handoffs implicitly.

Only base libc and Go standard library are selected; no external runtime module
or source library. Release private headers are build inputs with pinned hashes
and original notices as in the research; any redistributed material must retain
its licenses/NOTICE. Independent Conformance, Console, actual numeric resource
and forwarding qualification remain required. Core #42 and M1 stay open.

## Scoped runtime checkpoint

[Core PR #84](https://github.com/gonz0w/arxwall-core/pull/84) implements the
reviewed reader/client/cache/API/CLI boundary together. The [native component
receipt](../research/M1/ntpd-status-component-2026-10-15.md) records the exact executed
signed candidate, passing selected cases, four unqualified earlier attempts and
explicit gaps. This does not complete every Test Design row, independent
Conformance/Console, installed-service/forwarding/resource qualification or M1.
