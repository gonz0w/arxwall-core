# Unprivileged OpenBSD inventory reads

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [M1 engineering](../milestones/M1/EDD.md),
[inventory Test Design](../milestones/M1/inventory-TDD.md).

Keep OS, interface/address/counter and numeric route reads outside the PF helper.
The internal collector refuses root, unsupported hosts and unidentified native
profiles. Initial parsing targets OpenBSD 7.9 AMD64.

The 2026-12-13 revision proposed for [#146](https://github.com/gonz0w/arxwall-core/issues/146)
reads `kern.ostype`, `kern.osrelease` and `hw.machine` through Go's OpenBSD
`syscall.Sysctl` on every collection. This removes one utility launch per scan.
Only these three strings are read. Check the three-second budget before each
synchronous query and at completion. Discard late answers. A blocked kernel
call can delay return. No worker continues in the background. The previous
`/sbin/sysctl` invocation remains an independent check in the native test.

After identification, run `/sbin/ifconfig -Aa`, `/usr/bin/netstat -inb`,
`/usr/bin/netstat -rn -T 0 -f` separately with fixed `inet` and `inet6` arguments,
then the [service read](0022-base-service-presence.md). No caller supplies commands, arguments,
environment, stdin or paths. No shell, PF privilege or third-party library is used.

The [ifconfig manual](https://man.openbsd.org/OpenBSD-7.9/ifconfig.8) documents
`-A` for full aliases. The [netstat manual](https://man.openbsd.org/OpenBSD-7.9/netstat.1)
documents byte counters and numeric output. Read addresses from ifconfig, not
truncated/repeated netstat address columns. Take counters once per `<Link>` row;
never sum address rows. IPv4/IPv6 routes are separate sections and explicitly
read routing table zero. Alternate tables, MPLS, topology relationships,
media/CARP/VLAN details, daemon health and PF accounting follow separately.

Record section start/completion times and distinguish ready, unsupported,
permission-denied, timeout, malformed-output, limit-exceeded, canceled and native
error. Failed sections contain no facts. Networking sections skipped after a
failed OS read are not-collected; a failed read is not evidence of unavailable
network capabilities. Preserve parent deadlines as timeouts, separately from
explicit cancellation. A successful empty route table has an explicit empty
list. Preserve missing interface MTU and unreported MTU locking as absent. Interface names
and indexes are observed identifiers, not proof of lifetime across generations.
Do not calculate throughput or combine separate reads into an atomic snapshot.

Accept only known required layouts/numeric fields. Canonicalize numeric route
prefixes, retain IPv6 zones and multipath rows, and preserve 64-bit counters.
Skip unselected indented interface metadata without returning it. Reject malformed
selected fields, duplicate interfaces/indexes/addresses/link rows, incomplete text,
integer overflow and resource violations instead of returning a partial list.
Any failure of OS identification prevents the remaining network reads.

Each subprocess has a three-second context and four-MiB combined stdout/stderr
cap. The generation context is fifteen seconds; no more than one command is active
within a Collect call. Parsing caps line length at 4096 bytes, lines at 16384,
interfaces/counter records at 128, addresses at 1024 and routes at 4096 per family.
These are initial component limits, not promised supported network sizes or
measured M1 memory/performance results. The future scheduler must serialize Collect
calls; this internal component does not provide the shared cache or HTTP refresh.

Use explicit pipes, a fresh process group, no inherited stdin, and a fixed clean
environment. A small first-party CGo wrapper invokes base-libc
[waitid](https://man.openbsd.org/OpenBSD-7.9/waitid.2) with WNOWAIT/WNOHANG to observe
only the owned child without reaping it. Wait for both drains or cancellation.
On drain completion check immediately, retrying every ten milliseconds only
while exit is unconfirmed. Keep the PID reserved until process-group
cleanup, then reap it. This avoids signaling a reused group ID and preserves a
child's successful exit when it closes pipes before terminating. Apply the output
cap to both streams, discard raw diagnostics and close/reap on cancellation.
Pure-Go builds fail closed because this cleanup primitive is unavailable.
Darwin portable tests also exercise the libc wrapper; they do not qualify OpenBSD.

An exited group containing only a zombie can yield EPERM on Darwin. Accept that
result only after waitid confirms the direct child's exit and both streams reach
EOF. Fixed unprivileged reads cannot change identity; signaling an owned live
member succeeds. Other cleanup/native errors are failures. Arbitrary executable
or hostile descendant execution is not an extension point.

This component does not install pledge/unveil, a production executable, a service,
or an HTTP endpoint. Its execution policy and startup/inherited-descriptor hygiene
need separate qualification before packaging. Kernel-uninterruptible waits and
process-wide fatal containment remain startup/availability qualification; user-space
fixture deadlines alone do not prove hard real-time bounds. Native evidence must
compare actual unprivileged reads with independent interfaces, counter and route
oracles and record exact source/kernel/header inputs and scoped no-change results.

If waitid reports ECHILD, an unexpected waiter/signal policy has consumed the
owned child and its PID is no longer reserved. Close pipes, release the process
handle and return native-error without signaling or waiting on that ID. Startup
must keep child ownership under the collector; this guard prevents collateral
signals but cannot promise cleanup of descendants after ownership is lost.
