# Disposable release-pinned ntpd status protocol research

Tracks [Core #42](https://github.com/gonz0w/arxwall-core/issues/42), the reviewed
[service-health packet](../../docs/milestones/M1/service-health/README.md),
HLTH-R01/R02/R03 subsets, and M1 NATIVE-01, PARSE-01, FAIL-01, PRIV-01,
LIMIT-01, NOCHANGE-01 and BUILD-01. It adds no product privilege boundary,
collector, public contract, service control or dependency.
The [exact native receipt](../../docs/research/M1/ntpd-status-protocol-research-2026-10-15.md)
records first-candidate scoped success, actual unsynchronized agreement and the
remaining acceptance; synthetic synchronized fixtures do not qualify that native
state.

`make native-ntpd-protocol` requires a clean signed candidate and the existing
pinned isolated OpenBSD 7.9 AMD64 QEMU lane. It fetches the official full release
source archive into ignored `.tools/ntpd-source`, verifies its pinned SHA256
before reading members, and selects only nine fixed regular files with exact
per-file hashes. No general archive extraction occurs. Selected upstream files
retain their copyright/permission notices; [NOTICE](../../NOTICE) and
[pins](../ntpd-source.json) record provenance. No upstream implementation is
compiled into the observer; three unmodified ntpd headers supply native ABI
declarations, with the installed imsg header providing the message layout.

Inside the VM, base signify verifies/extracts the embedded release checksum list
using the existing OpenBSD 7.9 base public key. That key and extracted manifest
must match the pinned files; the host already verified the full archive and
selected members against that manifest's archive hash. Installed imsg and ntpctl
manual hashes must match the release inputs. The exact guest ntpd executable's
build provenance is not established by these source/header/manual matches;
compatibility is separately checked through actual bounded native replies.

## Independent native observation

The new root-only research entry permits only observe/selftest, clears extra
descriptors/groups, corroborates the exact OS/release/architecture and sets
descriptor/core limits. Observe checks the fixed socket's safe ancestry,
root ownership/group, mode 0660 and single link; it connects as root and checks
root peer credentials plus unchanged device/inode/ownership/mode. These checks
are observations of a trusted root-owned endpoint, not executable identity or
continuous replacement-proof authentication.

Before sending any request or reading a reply it permanently drops all real,
effective and saved UID/GID values to 65534, clears supplementary groups, locks
empty unveil and pledges stdio. It then sends only IMSG_CTL_SHOW_STATUS and reads
one fixed 64-byte native response within a three-second monotonic budget that
starts before socket inspection/connection. No peer/configuration dumps, native
control actions, privilege passed to Core or caller-selected targets exist.

The decoder compiles against pinned release declarations and independently
validates the 16-byte header/48-byte payload layout, operation, exact length,
zero peer ID, positive bounded sender ID, boolean fields, count consistency,
finite clock offset, nonnegative native times and supported stratum. Sender PID
is framing metadata, not authentication; it is never published. Native padding
is ignored and never copied to public output. A complete validated local
unsynchronized report is data, not a failed collector or an appliance alarm.

Reject extra bytes delivered with the frame or already queued at completion.
The real daemon keeps the stream open; this protocol cannot require EOF, and
later packets are outside this finite observation. Unexpected ancillary data
or truncation produces immediate process exit with no accepted facts. The actual
observer pledges only stdio; synthetic receive tests use stdio/recvfd so they can
corroborate actual descriptor delivery and the explicit process-exit rejection.
They do not substitute for native kernel policy tests under the observer pledge.

Two independent protocol observations bracket one fixed root ntpctl status
capture through the existing bounded authority probe. A separate first-party
text parser follows the pinned release formatter, including optional peer/
sensor/constraint branches, exact newline rules, canonical integers, stratum,
finite signed three-decimal offsets and 64 KiB/64-line/4,096-byte line caps.
Selected synchronization/count/constraint-mode/error facts must agree across
both native brackets and the intervening text. A displayed clock offset must
fit the native before/after range with only 0.000500001 ms rounding tolerance.
Dynamic constraint-time offset text is grammar-checked but not independently
validated as clock accuracy. A changing selected bracket fails without retries.

## Synthetic transport and preservation gates

Nineteen fixed socketpair cases exercise actual complete status requests and
prequeued responses: synchronized/unsynchronized positives; wrong operation,
length, descriptor marker, peer/sender ID, boolean, counts, NaN/Inf, invalid
stratum/time; truncated/duplicate/empty frames, a stalled peer and one actually
sent descriptor. Each exact child outcome and owned child reap is mandatory.
All receive parsing runs after privilege drop; a failed attempt to regain root
is checked separately. Four entry/authority refusals must return silent exit one.
Synthetic synchronized data is never called a synchronized native ntpd result.

The existing selected configuration/PF/forwarding/route-topology/accounting-name/
ntpd-file preservation checks, raw private snapshot capture, source closure,
native executable/header/key hash stability, bootstrap-key refusal, owned VM
teardown and immutable base-image verification remain mandatory. No rc script,
service start/enable, clock/configuration change, remote probe, host mount or
outbound guest network is introduced. Snapshot equality is not forwarding traffic
or resource acceptance. Signals target only owned synthetic child handles.

Private native status bodies, utility replies and diagnostics remain in ignored
`.tools/native-ntpd-protocol-private.json`; snapshots are in a separate private
artifact. Publish only allowlisted checks, observed synchronization state,
counts/bounds and exact source/tool hashes after successful teardown. Failures
and unexecuted native states stay explicit. This is finite research, not an
installed helper, authenticated Core transport, confinement proof, public health
API, independent clock correctness or full M1 acceptance.
