# Fixed observed context source

Partial source for Core #45/#47. No native observation or admitted production
plan is claimed. `install_context_capture` accepts only the existing root
caller's actual retained PF descriptor, original read ticket and expected rule
count. It returns two32-byte DATA fingerprints, never a selector, installed-map,
topology authority, caller grant or fresh-target owner. All failure outputs are
zero. Installed/guardian/compiler admission gates remain unchanged and false.

The current source selects exact **OpenBSD8.0/amd64** with root identity checks
after the bounded compatibility closure below. Earlier7.9 observations remain
historical; this source adaptation is not8.0 qualification.
No process, listener, network request, supplied path/command, provider registry,
new FD or private root Go service is introduced.

## Authenticated OpenBSD8.0 source inputs

The8.0 input dependency was resolved on2026-10-25 for source development only.
The official [8.0 release page](https://www.openbsd.org/80.html) publishes the
base public verification key. That exact public key matched the fetched official
key, and the signature on the official
[`SHA256.sig`](https://cdn.openbsd.org/pub/OpenBSD/8.0/SHA256.sig) verified using
the existing development host's standard Node Ed25519 verification primitive.
No keys, verifier software or product dependency were installed. This was public
source authentication, not execution of LAB product tests/validators or target
code. The release archive's `sys/conf/newvers.sh` identifies `osr="8.0"`.

The downloaded [kernel source archive](https://cdn.openbsd.org/pub/OpenBSD/8.0/sys.tar.gz)
matched signed SHA256
`964b1aed7839b86f4e010a0fdd03dcd409e6f569e69fe85f95e5fceb740c2aaf`.
Public-key file SHA256 is
`fd6c45a7d0ff1755b56cb4964464ea8a8368523da0025e875c4cfe4e46c0fdd3`;
signed-manifest SHA256 is
`69a1cccd2da56de6a771771b55d87d1944c22e810663677bf0727729df5fd331`.
Selected regular members and byte identities are retained with the input
authentication/provenance record outside the repository. No archive script was
executed, entire source tree vendored, old source replaced or upstream patched.
The older7.9 receipts below remain historical. Authentication does not qualify
target compilation, ABI behavior, atomicity, capacity, timing or installed use.

The source determines these concrete observation boundaries:

| Fact | Exact8.0 source contract |
|---|---|
| Interfaces/addresses | `net/rtsock.c:sysctl_iflist`, `net/if.h:if_msghdr/ifa_msghdr`, `net/if_dl.h:sockaddr_dl`; fixed NET_RT_IFLIST in table/domain0;128 interfaces/1024 addresses and complete bounded message parsing |
| Extended interface flags | `sysctl_iflist` still does **not** populate `ifm_xflags`. `kern/sys_socket.c:soo_ioctl` dispatches interface commands even on an AF_UNIX socket; `net/if.c:ifioctl_get` supplies SIOCGIFXFLAGS, excluding internal MPSAFE/CLONED bits. An actual guardian-owned socket can support this fixed read without creating a descriptor; its original lifetime/namespace must remain corroborated |
| Routes | `net/route.h:rt_msghdr/rt_tableinfo`, `net/rtsock.c:route_sysctl`; table/domain0, both families, complete4096-route/4MiB-bounded reads; preserve index, prefix, gateway, priority, flags and relevant metrics rather than silently dropping more-specific/ECMP/dynamic shapes |
| TCP/UDP bindings | `sys/sysctl.h:kinfo_file`, `kern/kern_sysctl.c:sysctl_file/fill_file`; KERN_FILE_BYFILE with DTYPE_SOCKET enumerates kernel PCB tables, not process FD counts. Project only family/table/local address/network-order local port/protocol/TCP state; include TCP LISTEN and relevant bound UDP, preserve wildcard conflicts, omit kernel pointers/PIDs/credentials. ENOMEM, truncation, non-integral/unknown rows or output ceilings refuse |
| IPv6 wildcard family | `netinet6/ip6_output.c` rejects disabling IPV6_V6ONLY and documents no IPv4-mapped support. Do not infer cross-family wildcard behavior from another OS |

The unvalidated [typed provider increment](../../contracts/observed-compiler-v1.md)
now connects that actual root collection to the existing observation-free
compiler. It combines policy-only input, protected current selected material and
bounded interface/route/listener DATA. It does not synthesize facts from the older
fingerprints, stale M1 inventory or a caller-provided "observed" flag. The existing
versioned7.9 compiler profile is not positive8.0 qualification, and installed
admission remains closed. Target compilation, the real typed producer, resource
and fresh-path proof, and the rest of the8.0 platform port remain unqualified.

### Bounded8.0 PF rule-read adapter source

Core #47/#45 now gives only `install_noanchors`, `install_rules`, `install_rule`
and `install_end` a private exact8.0/root/amd64 guard. The authenticated archive
above supplies `pfvar.h` (SHA256
`23a0cf5ee27689a3d5c6e609f4e33075712b074bba9e35b526d6fe94f0f9fd5f`)
and `pf_ioctl.c` (SHA256
`460046f4bd6fb4d45559ba8564a0f2d82f0bdafb2c5ff85c6ea6a17417b07f2b`).
Target assertions cover the consumed32-bit action/ticket/rule-number fields and
64-byte label; reads explicitly select `PF_GET_NONE`. GETRULES retains the
original clone-bound ticket/count. GETRULE advances that ticket's cursor and
returns its actual number for the existing caller comparison; repeated EOF on
the SAME ticket remains `ENOENT`, replacement is checked before EOF (`EBUSY`),
and unknown GETRULE/DIOCXEND tickets remain `ENXIO`. End makes one explicit call;
uncertain retirement stays with the original caller, without retry or adoption.

The new `native/guardian/tests/install-rule-read-test.c` includes the actual
adapter with intercepted identity/uname/ioctl leaves and refusal-only uncalled
product stubs. Its exact-release/root, count/sequence, malformed-label/anchor,
EOF/replacement/unknown-ticket and uncertain-end expectations were authored
before the adapter edit and are **UNCOMPILED/UNRUN**. This fixture is not native
evidence or a no-ABA/mutation-counter proof. That checkpoint kept the remaining
guards at7.9 pending the fixed-execution source slice below. No versioned
policy/compiler profile, installed admission gate, frozen evidence or full8.0
bootstrap qualification changes.

### Bounded8.0 fixed-execution source

The same private exact8.0/root/amd64 predicate now covers the seven existing
program/program-same/birth/wait/signal/clock/pause providers and four rule reads.
Official `src.tar.gz` SHA256
`9984c74ff875b5ff041e4676a7f3e4e1ead2cc47a284d705eb9f37cbec4fe795`
was authenticated against the retained public-key/signed-manifest binding. The
retained twelve pfctl members include `pfctl.c` SHA256
`f12a46245ab3e9cbaa706983afc280a69c6e795d62259b3ad8b81784dc465df7`
and `parse.y` SHA256
`43b72e9dd08d1877708eb7ca2e7708f3c79d653f65eb94d2d9abd09eb3f89737`.
The authenticated sys archive above also supplies the retained wait/signal,
fork/exec, resource/time and metadata headers/kernel implementations. Acquisition
records and selected members remain outside the repository; the historical
archive-stream witness limitation is not installed executable authentication.

The fixed `/sbin/pfctl -N -q -o none -f -` argv and `LANG=C`/`LC_ALL=C` environment
are unchanged. Stock8.0 pfctl clears interface skip flags and reloads
`/etc/pf.os` before parsing/commit: failure does not mean no effects. Existing
owner failure/unknown holds remain. Wait now requires terminal exited/signaled
status for the exact original PID; stopped/trapped status is unresolved and
leaves caller status untouched. Signal success never proves retirement. The
sole-waiter/SIGCHLD contract, input/metadata checks, child reset/resource/FD path,
monotonic conversion and original owner deadlines remain; NOFILE128 is an upper
bound subject to kernel clamping, not a capacity proof.

`native/guardian/tests/install-execution-test.c` authored these expectations
before adapter edits. It includes the actual source with every OS leaf
intercepted, using fake fork and noreturn longjmp exit for child setup/exec
failure cases. It constructs no positive install owner. All checks are
**UNCOMPILED/UNRUN**. The existing rule-read fixture remains compatible; owner
deadline/backward-clock cases stay in the existing install fixtures. The later
compatibility closure below advances the remaining native selectors. Installed
executable/loader/library/pf.os custody, update exclusion,
actual lifecycle/resource behavior and complete8.0 bootstrap/native qualification
remain pending. Policy/compiler profile strings and closed admission stay intact.

### Remaining8.0 source compatibility closure

The six guardian source groups now select exact root8.0/amd64: install staging/
PF device/status/state clear/context/entropy, watchdog, V1/V2 storage, LAN and
the fixed compiler's original operations. The duplicate install execution/read
guard is consolidated with its existing platform guard. Both compiler request
frame versions target8.0; `ARXCQ01`, `ARXCQ02`, `ARXCB01`, `ARXCF01` and actual
`openbsd-7.9-*` data grammar/profile strings remain unchanged. Non-BSD refusals
and every false installed/LAN/compiler admission gate remain.

The retained authenticated sys/libc closure members add VFS/statvfs/directory,
watchdog, PF state-export, socketpair/accept and confinement/identity source.
They use the same official archive hashes above; acquisition/member records stay
outside the repository. Stock watchdog absence is `EOPNOTSUPP`, a driver may
clamp its period, and even reads can tickle it while auto mode is enabled;
existing owner ordering and qualification holds stay. Directory close frees its
stream before attempting the FD close, so the adapter clears the consumed stream
pointer before that call. Uncertain close retains the original FD and attempted/
poisoned history without fallback close, dereference or retry. These
API facts do not prove crash durability, actual driver fit or native timing.

Two additional terminal-wait checks retain uncertain original LAN/compiler
ownership on exact-PID stopped/trapped reports. Default inbound LAN state now
requires network-order routing IDs WIRE=`UINT32_MAX` (normal return routing)
and STACK=`0`, matching stock PF's PF_IN/default-rdomain export. Both-zero,
other sentinels/domains, NAT, route overrides, foreign rules and duplicate tuples
still refuse; no broader routing authority is selected.

Existing watchdog/LAN/compiler/context/read/execution fixture sources gained
exact-target/refusal and wait/routing expectations before these body edits. A
small `tests/storage-platform-test.c` includes the actual V1/V2 adapters and
intercepts VFS leaves to cover missing/unknown results, bounds and once-only
failed-close/scan history. Required build modes are noted in fixture comments;
there is no integrated native fixture runner. The explicit context-only fixture
mode selects refusal stubs for unrelated providers, avoiding synthetic/real PF
header collisions; it supplies no native owner or runtime override. Its selected
field/digest views cannot establish native-header ABI compilation. All builds/
tests/checks/hooks/formatters/validators are **NOT RUN**. Existing owner deadline/
failure suites remain separate unrun acceptance.

No guarded providers in these six source groups intentionally retain7.9; this
does not port M1 inventory or qualify all Core/native8.0 behavior. Installed
binary/loader/library/pf.os custody, actual peer/process/FD/compiler retirement,
watchdog/reset/hardware, resource/pressure/timing, VFS crash durability, boot/
old-producer lineage and effective firewall/direct-LAN behavior remain native
qualification gaps. Source custody and intercepted bytes discharge none of them.

## Exact observations and refusals

The native fingerprint includes the original ticket/count, PF-running state,
status checksum, debug/host ID/reassembly/syncookie mode/status interface, every
global PF limit and default timeout, syncookie watermarks, and the actual PF
interface/group current and pending flags, including skip flags. It independently
enumerates root `arx_` constant tables and every plain canonical IP prefix.
GETADDRS receives identity-only table bytes: retained source rejects the flags
that GETTABLES returns. Named state/source limits must be absent with the exact
retained API errors (`ENOENT`/`ESRCH` respectively); queues and anchors must be
absent. Foreign/mutable tables, negated/weighted/interface-route table entries,
unknown families, malformed data and every truncated/over-budget result refuse.

The topology fingerprint uses fixed read-only NET_RT_TABLE/IFLIST/DUMP sysctls,
explicitly selecting table0 and requiring routing domain0. It records actual
interface index/link name/type/address, flags, serialized IFLIST extended-flag
field, link state, MTU, metric, assigned address/netmask/peer, and IPv4/IPv6
destination/gateway/mask/
output-interface/source-address routes, priority, flags and relevant metrics.
Unsupported address extensions, labeled/MPLS/BFD/source-routed shapes or routing
domains refuse rather than disappearing from the projection. Retained
`sysctl_iflist` does not populate `ifm_xflags`, so hashing that returned field
does not establish coverage of the underlying actual interface extended flags.
Sockaddr identity fields are projected while `sin_zero` and per-sockaddr
alignment padding are ignored; only the bounded final-message alignment tail is
required to be zero. Packet/use/reference counters, kernel pointers and ABI
padding do not enter the identity.

Every scalar has explicit canonical big-endian encoding. Complete record hashes
are sorted and duplicate/ambiguous records refuse; kernel enumeration ordering
does not change a binding. Two complete native/topology observations must agree,
bracketed by three EOF probes on the SAME original PF ticket. A replacement's
EBUSY cannot be hidden by obtaining a fresh read ticket. No sampling or fallback
returns a positive context after an unsupported or failed read.

This is not an atomic kernel snapshot or a full semantic rule-map comparison.
Neither the PF checksum nor labels alone cover complete PF behavior. The actual
selected store/material, original successful fixed loader, retained map/ticket,
exclusive supported writer and no-ABA/native profile remain independent required
premises. These older fingerprints do **not** establish that declared compiler
facts match actual interfaces, addresses or routes. The separate typed source
increment implements that derivation but still needs native qualification; no
declared field is relabeled observed by the older fingerprint component.
Capture belongs before arming; no syscall,
sort or whole guardian responsiveness/timing bound has native qualification.

The fixed engineering read ceilings are128 tables,65536 total table addresses,
1024 PF interface/group entries,128 interfaces,1024 assigned addresses and4096
routes. Each kernel routing read has a4MiB sentinel buffer. Combined static read
workspace is asserted below8MiB. These refusal ceilings are not admitted scale,
native RSS or complete appliance resource evidence. No oversized read retries or
larger allocation is introduced.

`install_entropy` has no identity input: supported-root source uses one32-byte
`getentropy` call, refuses failure/all-zero output and otherwise copies detached
bytes. Failure and host fallback zero the output. This is source for server-owned
IDs only; no actual entropy/credential/key operation ran during these checks.

## Provenance and finite source checks

Retained sys archive SHA256
`c9ef294021ef7aafd5f18ffe8ebfed63394e5a86d65d7436d6db78551f9d57f1`
was verified before use. Eleven needed regular members were read into a new
retained owned source directory. Existing matching extracts were byte-compared;
no fetch, existing-source replacement or host operation occurred. Exact member
digests are in `.tools/context-source-51nbza3j/provenance.json` (SHA256
`d58a06b829ac00f3f48e41c75bd264245d6ebbe914bdd7055c9c8e2d6a948fab`).
In particular `pf_ioctl.c`, `pf_table.c` and `rtsock.c` determine the absence
errors, zero-flags GETADDRS identity and complete-message alignment handling.

The retained src archive SHA256
`fb305c553059b48e8ee64539f392b783cb38a67865823f6f6a94f3b220a1268b`
was separately verified before reading regular member `include/sha2.h`, SHA256
`533cc52fd2f35af94a46e80cbae6bc887c7e88e3eef5d11396d382f3da29306e`.
The base header defines `SHA2_CTX`; its SHA256 update takes an unsigned-byte
pointer. Production and the intercepted function signatures use those exact
types. The prior fixture had invented `SHA256_CTX`, masking a native compile
error; that prior pass is retained as pre-correction evidence. Header provenance
is in `.tools/context-sha2-source-9xx29c_l/provenance.json`.

Eighteen named expectations were fixed before the reader body in
`native/guardian/tests/context-cases.txt`, SHA256
`3d1d2dffd316a676b10921663476819de997d79e502035fd422ab7052e1fd6fd`.
The focused host fixture intercepts every subject identity, PF ioctl, sysctl,
entropy and digest operation. Its deterministic digest shim tests canonical
field inclusion/stability only; it does not execute or qualify base SHA256 or
the native ABI. Production uses OpenBSD's existing base SHA256 implementation.
The host refusal link proves zero outputs and zero subject calls. Actual source
results and all earlier failures/passes stay in the candidate manifest; no full
foundation/Go/PF/native campaign, service, credential, CI or deployment ran.


### Stock OpenBSD 8.0 executable ownership

The base `/sbin/pfctl` executable on the isolated 8.0 amd64 image is
`root:bin` (UID 0, GID 7), mode 0555. Keep the provider's exact descriptor and
path comparison, sole link requirement, regular-file checks and root-owned
directories. The provider expects the release executable's bin group. A
different group, including wheel, still refuses before launching the child.
The fixed release expectation grants no additional execution or startup
authority.
