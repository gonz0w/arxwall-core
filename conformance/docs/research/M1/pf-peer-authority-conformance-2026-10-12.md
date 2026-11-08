# Independent PF caller UID denial with group socket access

Date: 2026-10-12. Scoped native qualification passed; full M1 remains open.

| Repository | Executed signed candidate |
|---|---|
| Core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `3596c7c469cc4c1adf3a8cf77f8b1ef8d3c4fb0e` |

The [sanitized receipt](pf-peer-authority-conformance-2026-10-12.json) binds actual
native execution to 275 frozen source files: Core 134,
Console 38 and Conformance 103. Core/Console
merge signatures and the Conformance SSH signature/author DCO were verified.
Current selected blobs matched committed inputs before and after qualification.
The evidence follow-up changes documentation only. Fixed native startup paths
are normalized to `disposable-startup/`; build-info filenames retain their
basenames. Credentials, private socket paths, process identifiers, descriptor
rows and raw inventories/diagnostics are excluded.

All 110 native independent Test/Fuzz seed groups,
19 ordinary checks and all eleven aggregate PF checks passed. The distinct peer
receipt requires both group-access cases as well as all prior descriptor, idle,
outage, recovery, expiry and cleanup checks. Historical seven/nine-check receipts
retain their actual candidates and scope. Host foundation, Go build/test/race and
seven bounded fuzz targets passed, including 59 Python tests. Final peer-oracle source build/tests/race passed. Native fuzz executed seed corpora; Core
startup suites compiled only.

Actual CGo Core/CLI/helper compilation and verified pure-Go Console/checker/component
execution used OpenBSD 7.9 AMD64, Go 1.27.1 and base cc. QEMU 11.1.1 TCG ran on the
ARM64 host with four CPUs, 4096 MiB and no host mounts. Only the explicitly owned
disposable guest was exercised; products, socket policy/modes and dependencies
were unchanged. No installed service or live gateway/NAS/compute system was touched.

The root fixture launched two fixed wrong-UID profiles. Each independently checked
its actual real/effective UID/GID and complete supplementary group list before dial:

| Group-access profile | UID/EUID | GID/EGID | Supplementary groups | Rounds |
|---|---|---|---|---|
| Matching primary socket group | 32765 | 32767 | empty | 16 |
| Matching supplementary socket group | 32765 | 32765 | exactly 32767 | 16 |

All 32 native seqpacket connections received the canonical no-fact unauthorized
reply before any request bytes or descriptors were sent. The received reply
proves socket reachability; a filesystem refusal or failed connection cannot
qualify. Each server connection then reached EOF before the client's two-second
deadline. Client deadline/error, trailing response bytes, ancillary/truncation,
extra/duplicate fields, non-JSON whitespace or a facts/timeout reply would fail.
A native transport regression requires actual server EOF to return exactly Go's
`MSG_CMSG_CLOEXEC` and OpenBSD's `MSG_DONTWAIT` input flag pair. The closure oracle permits only these two receive input
flags alongside zero data/control bytes and EOF; end-of-record, truncation, unknown
flags and client errors remain failures. The receipt records these successful
fixed predicates, without exporting precise
per-request timings. No active peer assertion was retried.

Every denial was followed by a successful authorized UID/GID 32767 PF read and
exact native fstat descriptor-slot restoration within two seconds. The same owned
helper remained real/effective UID/GID 32766 with no direct children before every
snapshot; the original baseline required three equal snapshots. Exact slots,
rather than counts alone, detect displaced descriptors. The original pinned
API/CLI/full Console PF facts were unchanged after each group-access profile.
The helper was never restarted between the peer cases, descriptor pressure and
idle session. Actual group reachability cannot confer the helper's caller UID
authority. This does not claim a general GID-based helper authorization policy.

All existing sixteen 64-descriptor denials, sender-handle preservation, per-round
health/native descriptor restoration, bounded authorized idle closure and original
pinned views also passed. A fresh independent pfctl/public bracket anchored the
existing helper outage to the latest successful facts. Missing/no-fact behavior,
honest stale retention, same-Core helper recovery, Core restart expiry and owned
process/listener shutdown remained mandatory and passed.

Ordinary native route/counter/API/CLI/Console checks, counter-oracle refusals,
ordinary checker root refusal and PF controller unprivileged refusal passed.
Configuration files, PF rules, forwarding flags and enabled services were unchanged;
route topology was unchanged while SSH activity could change counters. Bootstrap
key rejection, VM teardown, base-image integrity and unchanged selected inputs all
passed. Actual native fstat/ps, oracle/tool/executable hashes and exact public
receipts are retained in the sanitized JSON.

Finite aggregate-helper peer denial only. Worker interruption, sustained flooding,
RSS/CPU/p95, broader installed-service confinement, arbitrary orphan discovery,
forwarding/history profile requalification, physical appliance, external wire
metering, real browser/accessibility and full M1 remain open. Core #43 and
Conformance #17 retain their unchecked broader criteria. Conformance #71 is the
bounded scope; see the [Test Design](../../testing/M1-pf-peer-authority.md).

## Retained failed attempts

Attempt 1 at candidate `c09a6d158b96150ccdec38a36121b66775802e66` failed at `pf-helper-wrong-primary-group-peer-denial/round-1/no-request-denial-and-closure` and does not qualify. Actual preservation/cleanup gates remain in the receipt.

Attempt 2 at candidate `44323e4247078ec2250b53dabc1b27a342197268` failed at `pf-helper-wrong-primary-group-peer-denial/round-1/no-request-denial-and-closure/closure-frame` and does not qualify. Actual preservation/cleanup gates remain in the receipt.

Attempt 3 at candidate `3596c7c469cc4c1adf3a8cf77f8b1ef8d3c4fb0e` failed at `infrastructure/compile/ssh-banner-timeout` and does not qualify. Actual preservation/cleanup gates remain in the receipt.

The first full native failure grouped identity, dial, denial and closure guards;
it did not by itself identify the failing subguard. Fixed bounded diagnostics then
reproduced `closure-frame` for both group-access profiles against an owned native
transport fixture. Those short diagnostic runs are not qualification: both ended
at an infrastructure snapshot timeout with owned VM teardown/base verification.
Source inspection identified preserved receive input flags. The first mask repair
missed the kernel-added `MSG_DONTWAIT` flag; the second full candidate failed both
the native transport regression and peer closure guard and is excluded.
The final signed repair permits only Go's `MSG_CMSG_CLOEXEC` and OpenBSD's
`MSG_DONTWAIT` receive input flags and requires the exact pair in an actual native
seqpacket EOF regression. The staging retry at the same signed candidate reached an SSH banner timeout
without a completed suite receipt; its owned VM was torn down and the base image
verified. That infrastructure attempt is retained separately. Only the final
fully passing run qualifies.
Records, truncation, unknown flags, data/control and client errors still fail.
Product helper policy, modes and dependencies were unchanged. Unknown diagnostics
are reduced to a fixed execution-stage failure.
