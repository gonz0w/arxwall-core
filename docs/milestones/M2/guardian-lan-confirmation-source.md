# First-job guardian activation and independent LAN confirmation source

Backlog: [#45](https://github.com/gonz0w/arxwall-core/issues/45),
[#47](https://github.com/gonz0w/arxwall-core/issues/47) and
[#63](https://github.com/gonz0w/arxwall-core/issues/63), in held Draft104.
This is an incomplete source increment under the adopted guardian/compiler,
independent administrator and fresh-install boundaries. Installed, compiler,
commissioning, LAN-platform and verifier entry gates remain closed. No working
appliance, live policy change or native qualification is claimed.

## Implemented source composition

The retained install owner prepares the exact compiler-produced candidate. A
successful pre-arm owner first stages the immutable native input and retires the
old read transaction before that same watchdog is armed. Activation then has a
distinct original candidate loader, successful wait,
complete state clear, ordered installed-label map and the same armed watchdog's
original deadline. Failed or uncertain loaders cannot be replaced by a PID or a
successful receipt. Candidate and previous-policy loaders keep separate histories;
the original initial loader is never reset into another child.

`lan.c` consumes only that opaque activation. It obtains the actual protected
administrator verifier, exact job/candidate binding and one cached native LAN plan
from the same lifetime. It creates a fresh exclusive listener after activation;
neither Core nor a client supplies a listener, accepted FD, endpoint or path proof.
The native plan/ingress implementation and its limitations are described in
[the platform source finding](guardian-lan-platform-source.md).

The guardian accepts the TCP connection itself, corroborates its exact native PF
state, opens the fixed protected certificate/key and creates one private channel
and original `_arxverify` child. Source bounds allow at most 16 sequential children,
one outstanding child, and at most16 challenge attempts, each at most30 seconds
and capped by the original apply deadline. A display connection must be reaped successfully and all its descriptors
known closed before accepting a distinct POST connection. No keepalive, old TLS
session, Core session, forwarded header or accepted FD from another actor qualifies.

The fixed Go leaf uses only inherited channel/accepted/certificate/key FDs 3–6. It
requires a full TLS 1.3 handshake with resumption disabled and reads one bounded
HTTP 1.1 request. GET displays the candidate and an explicit confirmation form.
POST requires the exact numeric authority, HTTPS Origin, challenge, explicit action
and the operator-held administrator secret against the enrolled verifier. It has no
PF/backend authority, public RPC or secret logging. This uses standard-library
parsed HTTP; it does not claim strict original-wire framing admission.

Only the actual native child/channel owner can consume the private authenticated
result. It rechecks candidate/map/ingress and both absolute deadlines after those
checks, then consumes once. The actual activation admits confirmation before the
original 120-second deadline and writes the exact CF terminal record. Durable
settlement may finish afterward; it cannot race recovery. The HTTP success reply
waits for the same owner's known durable settlement acknowledgement. A lost reply
or a later nonzero verifier exit does not undo a durable commit.

Recovery uses the exact previous bundle and a separate original loader. The RF
terminal preserves the failed candidate's identity. Both terminal branches require
exact file readback, file sync, protected namespace publication, directory sync,
head readback, actual installed-map verification and known watchdog disarm. Unknown
outcomes retain ownership and refuse further work.

Stopping LAN admission revokes the listener immediately; it never waits for TLS or
logging before the watchdog/recovery path can run. Cleanup polls only the original
child, attempts TERM once and KILL once after 1 second, and never signals an unknown
wait identity. A 2-second retirement miss or failed close remains uncertain. Even
after durable confirmation, install release requires actual LAN descriptor cleanup
and original-child retirement. A settlement ACK is never reclamation proof.

## Fixed private wire, not a public authority interface

All integers are big-endian. The independent public synthetic bootstrap literal
was frozen before its producer and includes an existing synthetic enrollment
record. Neither parsed bytes nor fixture success creates a production owner.

| Offset | Bytes | Meaning |
|---:|---:|---|
|0|8|`ARXVL01` plus newline|
|8|32|single-use challenge|
|40|224|epoch, job, request, candidate revision, complete bundle, reserved commit, enrollment initial commit|
|264|64|NUL-padded exact compiler profile|
|328|32|armed sequence, original deadline, issue time, expiry (four u64s)|
|360|32|SHA256 of domain `arxwall-lan-path-v1` plus newline, full candidate bundle and path bytes|
|392|32|family, reserved zero, port, 16-byte address, ifindex, reserved zeros|
|424|104|exact protected `ARXAV01` verifier record|

Result 41 bytes: `ARXVA01` plus newline, the challenge 32, then display 1,
authenticated-confirm 2 or denied 3. Final acknowledgement 41 bytes uses `ARXVS01`
plus newline, the same challenge, then confirmed 1 or unavailable 2. The leaf also
refuses unknown values. The enclosing actual channel/child and activation lifetime
are indispensable; these messages are not exportable confirmation receipts.

## Verification and finite remaining work

Focused Go tests use public synthetic bytes and in-memory HTTP parsing; they do not
run TLS or parse real certificate/key material. Native owner/platform tests
intercept every PF/interface/socket/entropy/account/descriptor/process/signal/time
operation. OpenBSD cross-builds check source only. Existing broad/native gates
remain required and unrun for this candidate.

Remaining implementation/acceptance work is tracked in the same backlog:

1. Concrete guardian startup and caller composition, including exclusive use of the
   actual planned LAN endpoint, the qualified watchdog/hardware profile and
   independently observed topology/producer lineage. No current source entry
   supplies these from assertions or archive bytes.
2. Fresh commissioning placement and continuous custody for the fixed verifier
   executable, account, certificate/key and operator enrollment. No credentials,
   accounts, permissions or real target files were created by this increment.
3. Repeated-job journal/bundle rollover still needs the
   [storage/lifetime decision](guardian-rollover-decision.md).
   [Same-job challenge reissue](guardian-lan-reissue-source.md) is source-connected
   without extending the original deadline; its actual caller and native behavior
   remain unqualified. This is not an accepted end-to-end appliance workflow.
4. Exact supported OpenBSD 8.0 port/ABI and native PF/TLS/loader/confinement/resource,
   storage/crash/recovery, hardware-reset/boot and forwarding acceptance. The
   retained native source profile is still 7.9/amd64; prospective 8.0 packaging and
   arm64 cross-builds do not qualify either runtime.

PF #97 platform edge cases remain deferred. Source publication that triggers the
held self-hosted CI is not authorized. Historical broader-Go descendant retirement
remains UNKNOWN; these focused intercepted checks do not establish host clearance.
