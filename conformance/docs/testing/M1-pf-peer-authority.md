# M1 independent PF caller UID denial with group socket access

Status: implementation candidate; native evidence is recorded separately.
Scope: Conformance #71, bounded child of Core #43, related Conformance #17.
Requirements: M1-003/005/007/009; PRIV-01, LIMIT-01, CONTRACT-01, NOCHANGE-01,
BUILD-01 in Core's M1 PRD/EDD/Test Design and aggregate helper Test Design.

Only the explicitly owned disposable OpenBSD 7.9 AMD64 guest is exercised.
Core/CLI/helper compile natively with CGo; the verified pure-Go Console and
independent checkers execute on the native kernel. Product code, helper policy,
socket ownership/modes and dependencies remain unchanged. No Core package import,
installed service or live gateway/NAS/compute change is introduced.

The root fixture launches two fixed wrong-UID client profiles. The client checks
actual real/effective IDs and the complete supplementary group list before dial:

| Profile | UID/EUID | GID/EGID | Supplementary groups | Native required result |
|---|---|---|---|---|
| wrong-primary-group | 32765 | 32767 | empty | Socket connects through the configured filesystem group; canonical no-fact unauthorized reply and server EOF before two seconds. |
| wrong-supplementary-group | 32765 | 32765 | exactly 32767 | Socket connects through supplementary membership; the same canonical denial and bounded server EOF. |

Neither client sends request bytes or descriptors. A received denial, rather
than EACCES or a dial failure, proves socket reachability and rejection before
request admission. The actual helper uses the kernel peer UID as its caller
boundary. Groups grant fixture filesystem access but cannot confer PF authority.
The ordinary authorized UID/GID 32767 must remain able to read actual PF facts.
Client deadlines, timeout/error/fact-bearing replies, extra/duplicate fields,
trailing JSON, truncation, ancillary replies and response bytes after denial fail.
The entire connection, denial and server closure must complete before the client's
two-second deadline. No active peer assertion is retried.

OpenBSD preserves Go's `MSG_CMSG_CLOEXEC` and adds `MSG_DONTWAIT` for its
nonblocking descriptor, including at EOF. The closure oracle permits only these
two receive input flags; `MSG_EOR` (including an empty record),
truncation, ancillary bytes, unknown flags and client errors still fail. A native
seqpacket transport regression verifies the exact flag pair on actual server EOF.
Failure output is bounded and exposes only a fixed stage allowlist; unknown
diagnostics are reduced to an execution failure without native rows or paths.

Two mandatory checks are inserted after native PF/API/CLI/Console parity:
`pf-helper-wrong-primary-group-peer-denial` and
`pf-helper-wrong-supplementary-group-peer-denial`.
Each performs sixteen denial/closure rounds. After each round an authorized fixed
read must succeed and the exact native fstat descriptor set must return to its
initial baseline within two seconds. Native ps verifies the same owned helper's
real/effective UID/GID 32766 and no direct children before every snapshot. The
original generation's pinned API/CLI/full Console PF facts must match after each
profile. The existing descriptor-pressure, idle deadline, fresh native/public
re-anchor, outage/retention/recovery, expiry and owned cleanup checks still pass.

Qualification requires eleven ordered PF checks and the distinct kind
`independent-pf-peer-denial-descriptor-pressure-and-idle-composition-not-full-m1-acceptance`.
Historical seven/nine-check receipts keep their original scope and cannot qualify
this profile. Exact keys/types/unique fields, empty diagnostics and native
unprivileged controller refusal remain mandatory. Native fstat/ps hashes and
exact candidate/source/executable metadata are retained without private rows.

Behavioral regressions reject substituted UID/GID/group profiles, false closure,
client deadlines and fact-bearing/malformed denials; the existing PF fuzz target
includes the denial oracle. Python regressions reject historical kinds and a
nine-check list relabelled with the new kind. Run
`make check lint test secrets go-check go-race go-fuzz`, freeze clean signed source
closures for all three repositories, then run `make native-read`. All native
component groups, nineteen ordinary checks, eleven PF checks, authority refusals,
observation/configuration preservation, bootstrap key rejection, owned shutdown,
VM teardown, unchanged base image and unchanged source inputs must pass.

This is finite aggregate-helper caller-UID qualification. It does not complete
broader worker interruption, sustained flooding, resource budgets, installed-service
confinement, arbitrary orphan discovery, forwarding/history profile requalification,
physical appliance, real browser/accessibility or full M1 acceptance. Core #43
and Conformance #17 remain open.

## Sustained mixed collection

For [#43](https://github.com/gonz0w/arxwall-core/issues/43) and
[#145](https://github.com/gonz0w/arxwall-core/issues/145), run 30 rounds after
the helper and Core restart checks. Each round releases both fixed wrong-UID
no-request probes, an authenticated refresh and a pinned PF read together.
Require both original no-fact denials and server closures. Join all four
operations within two seconds. After the interval, require one or two
successive ready publications in the same instance. Check the intermediate
selection if a periodic tick also advanced the generation. Compare the
original pin again and require the helper descriptor baseline after every
round. Check the read-only capability before and after the sequence.

The mixed window must last 60–90 seconds within the existing suite deadline.
The barrier establishes a concurrent workload. It cannot prove simultaneous
kernel residency, interruption inside a PF ioctl or sustained appliance
capacity. The independent resource pilot follows this group when selected.

### OpenBSD 8.0 pressure profile for #145

Use the separate `arxpressure80` build tag on the disposable read, PF,
worker and rule checkers and the readcheck test binary. Compile the two
fixed C rule fixtures with `ARX_PRESSURE_80`. The default build and receipt
validators stay pinned to 7.9. Match the selected release against the guest
and every report. Do not infer it from the submitted receipt. No product
or installed service uses these switches.

On one stock 8.0 AMD64 overlay, require the ordinary read checks, all PF
checks and [active request cohort](M1-active-request-cohort.md), including
the prior worker failure matrix, interlocks and cleanup. Run the sustained
aggregate group independently of the controlled active dispatch. Report
completed rounds, elapsed nanoseconds and maximum joined operation time.
Reject incomplete rounds, any join at or beyond two seconds, a total outside
60–90 seconds, or a missing intermediate generation. Preserve the existing
descriptor, capability, refusal, snapshot, key rotation and teardown gates.
No receipt establishes continuous kernel residency or hardware throughput.

Use a private build directory for the five checker binaries and untagged
Console. The isolated controller loads the same driver modules as
`tools/native-rules.py`, selects `experiment_type(pressure80=True, build_dir=...)`
and requires `qualified(report, pressure80=True)`. Run the aggregate checks
under the original rules before installing labelled rules. Record two
independent snapshots per phase. Compare route topology excluding mutable
accounting, plus PF rules, started services, forwarding and configuration.
A failed aggregate phase stops before any worker fault. Retain the original
worker image and require the archived interlock markers and verified teardown.
