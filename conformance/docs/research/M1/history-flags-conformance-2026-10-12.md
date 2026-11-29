# Native interface flag identity transitions

Date: 2026-10-12 (project local date). Status: Scoped native pass; not full M1.
Related: [Test Design](../../testing/M1-native-history-flags.md),
[Conformance #63](https://github.com/gonz0w/arxwall-conformance/issues/63),
[parent #15](https://github.com/gonz0w/arxwall-conformance/issues/15),
[sanitized receipt](history-flags-conformance-2026-10-12.json).
Traceability: M1-002/003/005/008/009; COUNTER-01, CONTRACT-01, NOCHANGE-01,
RESTART-01, BUILD-01.

## Result and executed candidates

An original fixed test-only root controller changed disposable lo0 common flags
from 0x8049 to 0x804d, adding only IFF_DEBUG, then restored 0x8049. UP remained set;
MTU remained 32768. An independent original unprivileged SIOCGIFFLAGS/SIOCGIFXFLAGS oracle
converted both signed-short reads through unsigned short and emitted an exact
version-2 frame with canonical unsigned 16-bit common and extended fields. Their
common | (extended << 16) composition matched the entire public 32-bit field,
including the unchanged native extension. Its native read agreed with selected public
history flags before and after transitions. The existing original getifaddrs
oracle independently checked index/MTU and complete native counter source sets.

Before each change, the same explicitly owned Core was observed idle, then stopped
with expected native UID/GID and no collector children. Fixed mutation and an
independent flags read preceded the lower native counter read. Core resumed inside
the bracket, and exactly predecessor + one was selected explicitly. Its counter
intervals/totals fit lower/upper native reads; every old history sample remained
unchanged. Ready sources had changed flags, unchanged index/MTU/public domain,
nondecreasing real totals, identity-changed continuity and explicit null delta.
Counter intervals did not overlap and elapsed time stayed within 30 seconds.

Every subsequent appended adjacent pair had unchanged identity and exact source
differences/elapsed nanoseconds. Continuous rates began at the transition point,
without bridging prior flags. The first restored point likewise required an
identity gap, followed by continuous resumption. Actual CLI and compiled Console
full/HTMX fragment tables, source links and SVG agreed with pinned API history.
Original, changed and restored selected views retained their prefixes apart from
permitted read-time freshness aging. Intermediate periodic points received public
source/view comparisons; independent native brackets cover selected points.

| Executed repository | Revision | Signature |
|---|---|---|
| arxwall-core | `11d4c31849d4ca80d74bc7ca5e7d7b3dfc3f8242` | GitHub merge signature verified valid |
| arxwall-console | `22772925fc12e881f426ada9960ee0156b839521` | GitHub merge signature verified valid |
| arxwall-conformance | `2333ccfb97ba1df67f8c0fcee7f18c66e8359f5e` | SSH signature and DCO verified |

All candidates were committed, clean and frozen before execution. All
264 selected source files (Core 134, Console 38,
Conformance 92) matched their executed blobs before and after
the run. The evidence-only follow-up preserves the executed source closure.

OpenBSD 7.9 AMD64 ran under QEMU emulator version 11.1.1 TCG on Darwin ARM64
with 4 CPUs and 4096 MiB. Pinned Go 1.27.1 built
Core/CLI natively with CGo. Checksum-verified pure-Go Console/checker/components
cross-builds actually executed on OpenBSD. Core startup suites compiled only;
native fuzz executed seed corpora. Host race/fuzz remain separate gates.

## Mandatory outcomes

All 96 component Test/Fuzz seed groups,
19 ordinary checks,
7 aggregate PF checks and 25 history
checks passed. Ordinary composition independently checked 4
counter rows and 8 IPv4 / 14
IPv6 routes. Exact names, receipts, native/source/executable hashes, original
configuration hash equality and mandatory flags are retained in JSON.

- `history-initial-denial-missing-not-zero`: passed.
- `history-native-baseline-and-continuous-kernel-brackets`: passed.
- `history-timeout-gap-retained-facts-and-pinned-views`: passed.
- `history-partial-gap-retained-facts-and-pinned-views`: passed.
- `history-denied-gap-retained-facts-and-pinned-views`: passed.
- `history-native-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-owned-core-pause-native-timing-gap-and-pinned-views`: passed.
- `history-timing-recovery-continuous-deltas-without-gap-bridge`: passed.
- `history-identity-denied-native-counters-retained-inventory-no-slope`: passed.
- `history-identity-repeated-denial-preserves-null-clues-and-pinned-views`: passed.
- `history-identity-recovery-baseline-then-continuous-without-gap-bridge`: passed.
- `history-native-mtu-change-exact-first-identity-gap`: passed.
- `history-native-changed-mtu-continuous-deltas-and-pinned-views`: passed.
- `history-native-mtu-restoration-gap-and-continuous-resumption`: passed.
- `history-native-flags-change-exact-first-identity-gap`: passed.
- `history-native-changed-flags-continuous-deltas-and-pinned-views`: passed.
- `history-native-flags-restoration-gap-and-continuous-resumption`: passed.
- `history-initial-identity-denial-first-native-counter-publication`: passed.
- `history-initial-identity-repeated-denial-no-inherited-inventory`: passed.
- `history-initial-identity-first-recovery-baseline-and-continuous`: passed.
- `history-native-created-interface-first-zero-baseline`: passed.
- `history-native-disappearance-exact-first-missing-gap`: passed.
- `history-native-repeated-absence-null-facts-and-pinned-views`: passed.
- `history-native-recreation-baseline-and-continuous-zero-without-gap-bridge`: passed.
- `history-owned-product-and-listener-shutdown`: passed.

The wider suite reran initial/retained counter denial, actual timeout, real native
prefix plus synthetic malformed suffix, exact same-Core recovery, observed
35-second pause/timing gap, retained inventory identity denial, native MTU changes,
fresh-context startup without identity, genuine zero and owned lo1 disappearance/
recreation. Historical 22-check receipts retain their original scope and cannot
qualify this 25-check profile, including when retagged.

## Authority, preservation and cleanup

Products and independent native reads ran as UID/GID 32767 without supplementary
groups. The fixed original root controller required real/effective root, exact
OpenBSD 7.9 AMD64 profile, original MTU and admitted flags, and exact preflight/
change/restore arguments. Native preflight refused unauthorized users and unknown/
extra arguments. The read-only oracle required UID/GID 32767 and no arguments;
root and extra-argument calls were refused. Correct initial native frame and all
refusals passed before long Go builds. Both source checksums were verified before
native static base-cc compilation with warnings as errors. Native executable and
copied library/tool hashes stayed unchanged.

Both checker defer and outer driver restored flags successfully. Complete original
ifconfig -A and lo0 configuration hashes matched after fixed MTU/flag restoration
and owned lo1/marker cleanup. All five existing configuration/PF/forwarding/route-
topology/service-name preservation comparisons passed. Mutable route use/reference
counters can change; route topology remained unchanged. Both owned Core/Console
compositions stopped/reaped and released listeners. Fresh state and jail credential
were removed; copied ifconfig/netstat permissions returned to 0555 and fixture mode
to native. Original/copy executable, library and resolver/hosts/services hashes
matched. Authority/refusal/restoration/preservation/bootstrap/state/process/listener/
VM teardown/immutable baseline/source-input gates passed.

Host `make check lint test secrets go-check go-race go-fuzz` passed, including
58 Python tests and seven bounded fuzz targets. Five new behavioral test groups
reject skipped/borrowed transitions, changed prefixes or other identity clues,
missing nullable fields, fabricated rates/resets, ambiguous timing, dishonest
intermediate continuous points and malformed/signed/overflow/duplicate/truncated/
noncanonical native flags frames, masked public flags and substituted extensions. Wider receipt tests reject partial old receipts,
missing/non-boolean refusal/restoration gates and invalid/unequal configuration
hashes. Public evidence exports only fixed names/counts/hashes/flags/receipts;
raw inventory/totals/process rows, credentials and host paths remain private.

## Attempts

- Attempt 1, `865cd247757632e0e656424dc8e5d5f2ed10b573`: failed at `history-native-flags-change-exact-first-identity-gap`; retained at its actual candidate.
- Attempt 2, `edd919f920022299c9e2a31e922d22c63b09ec22`: failed at `history-native-mtu-change-exact-first-identity-gap/idle-predecessor`; retained at its actual candidate.
- Attempt 3, `2333ccfb97ba1df67f8c0fcee7f18c66e8359f5e`: all scoped qualification gates passed.

The first candidate failed at the first flag assertion; all 96 component groups,
ordinary/PF and restoration/preservation/VM/base/source gates passed. Source review
found the new oracle compared common 16-bit flags against ifconfig's combined
common/extended 32-bit public field. The signed repair reads both original kernel
ioctls and composes them exactly; no extension is guessed and no public bits are
masked away. Regressions cover nonzero extensions, full native/public equality and
rejection of extension changes hidden behind a common DEBUG change. The fixed write
controller still changes only the common IFF_DEBUG bit.

The second candidate failed at the existing MTU idle-predecessor guard before
flag runtime checks; all 96 component groups, ordinary/PF and restoration/
preservation/VM/base/source gates passed. Source review found expensive pinned
view checks occupied the interval before acquiring the owned pause and can allow
a periodic collection to start or advance. A signed follow-up checks old native identity
while stopped/childless, performs pinned old views after the transition and
keeps every intervening source/view comparison. No Core API request runs during
SIGSTOP. Exact idle-predecessor, first-publication, native bracket and gap/rate
guards stay strict and reject any residual pre-pause race.

## Remaining acceptance

Only this observed IFF_DEBUG identity change/restoration is qualified. Driver
logging/debugging behavior and security policy are not asserted. Flags/index
are observation clues, not proof of object lifetime or an atomic snapshot.
Routing-domain parity is a public source comparison, not independent native domain
qualification. Nonzero counter reset, other index/domain/flag cases, backward or
overlapping clocks, physical NICs, external wire metering, forwarding under these
fixtures, browser/accessibility, sustained resources and full M1 remain separate.
Parent #15's second criterion stays unchecked. Products remain read-only; no
runtime dependency, arbitrary native write selector, persistent service or live
lab change was added. Leave the PR open for maintainer review.
