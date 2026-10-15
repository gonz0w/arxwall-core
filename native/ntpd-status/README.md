# Fixed ntpd status reader

The [reviewed ADR 0024](../../docs/adr/0024-ntpd-status-read-boundary.md) defines
this foreground base-C component. It accepts no arguments, environment selectors,
service controls or caller-supplied targets. Core never executes it. The operator
provisions the fixed image and protected namespace; installed service/accounts,
boot recovery and live appliance use are outside this development component.

`make native-ntpd-status` builds and exercises it only in the pinned owned
OpenBSD 7.9 AMD64 VM. The runner authenticates the release source archive and
native signed manifest, retains the original private-header notices and checks
installed ABI/manual pins. The C compiler uses `-static -Wall -Wextra -Werror -O2`
with those headers; base libc is the only runtime library. No event library or
third-party implementation is linked. Cross-builds do not qualify this reader.

Privileged startup checks the fixed root-owned single-link 0555 image (64 bytes
to 8 MiB), protected directories and native socket/peer, then binds its separate
root-owned client socket. The image metadata is an operator namespace guard,
not proof of the executable chosen by hostile root. Qualification separately
binds the actual image hash and static ELF dependency profile.

Before listening or sending status, the reader permanently sets all UID/GID
values to 32764, clears groups, installs a zero-permission root unveil rule and
locks it, then pledges `stdio unix`. The explicit empty-permission rule activates
the closed filesystem view before locking; an inherited connected descriptor is
still a protocol capability. Only the fixed status opcode and strict native
frame validation implement the read allowlist. No raw descriptor, native padding,
PID, offset, peer list or diagnostic enters Core.

One connection, exact eight-byte request plus client EOF, then one exact reply
plus server EOF. Invalid or unauthorized admissions do not touch ntpd. At most
one native read per second; burst one. One accepted caller has 750 ms total;
Core has one second within the existing 15-second collection. Native connection
loss, timeout, malformed framing or rights stops the reader and retains its
socket. Kernel descriptor-policy refusal may terminate it. Core retains stale
facts or unknown, without restarting anything. Only an explicit operator who
has reconciled/reaped the owned old process may remove the exact dead endpoint
and start the same reviewed image. No reset/reconnect loop is provided.

The [native Test Design and fixture guide](../../tools/native-ntpd-status/README.md)
fixes executed scope, independent oracles and remaining acceptance. The existing
services v1 health/enabled fields remain unknown. This local synchronization
predicate does not establish independent clock accuracy or appliance health.
