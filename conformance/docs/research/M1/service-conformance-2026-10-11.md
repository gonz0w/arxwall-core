# Independent base-service process observation evidence

Date: 2026-10-11. Result: scoped native pass; full M1 remains open.
Related: [Test Design](../../testing/M1-service-composition.md),
[sanitized receipt](service-conformance-2026-10-11.json),
[Conformance #31](https://github.com/gonz0w/arxwall-conformance/issues/31),
[parent Core #42](https://github.com/gonz0w/arxwall-core/issues/42).

| Candidate | Exact qualification revision |
|---|---|
| Core | `60aff84e2a01012704baa08be0f4529a3689def4` |
| Console | `22772925fc12e881f426ada9960ee0156b839521` |
| Conformance | `8845765f869549b46fc4f78520c3184db9b5a076` |

All selected inputs match current files and these candidate Git blobs and were
rechecked after qualification. Candidates were clean. Conformance commits have
verified SSH signatures and author DCO. The evidence-only follow-up changes no
selected native source, harness, template, asset, vector or executable input.
Private stdout/stderr, keys, inventories and detailed failure receipts stay ignored.

Host foundation checks, lint, secret scanning, 20 Python regressions, normal and
pure-Go suites, race and OpenBSD cross-builds pass. Five bounded fuzz targets pass,
plus a final service-envelope run. Their exact execution counts are recorded in
the receipt. Large seed mutations reduced history/rule runs' throughput; passing
short campaigns are neither exhaustive coverage nor a native fuzz campaign.

The pinned disposable guest is OpenBSD 7.9 AMD64, patches 001–014, QEMU 11.1.1 TCG,
four CPUs and 4096 MiB on an ARM64 host, without host mounts or an external test
network. Core/CLI are built with native Go 1.27.1/CGo and the guest compiler.
Consumer checkers and Console use CGO_ENABLED=0. Build information, native base
command/header and fixture fingerprints are preserved in the sanitized receipt.
Existing Core startup infrastructure supplies builds; its product assertions are
not run or imported as independent service oracles.

34 mandatory independent Test/Fuzz seed outcomes pass, along with
seventeen ordinary Core/CLI/Console composition checks, seven aggregate PF checks
and eleven service API/CLI composition checks. The ordinary checker's root refusal
and PF/service controllers' unprivileged refusals pass separately. All required
names must pass; partial or skipped checks cannot qualify a receipt.

Our own KERN_PROC C reader derives all twelve aggregate rows across visible UIDs.
The independent before/after rows must agree and equal the cached public rows.
Four owned executables renamed `relayd` produce exactly four observed, one stopped
and one zombie match, including root and a second UID. A fifth nonmatching process
is excluded. Optional `unbound` absence is zero after a successful complete read,
with health and enablement remaining literal unknown. These are accounting-name
counts, not executable identity, configured intent, responsiveness or protection.
Only aggregate public counts enter the receipt, never native PIDs/UIDs/raw records.

Before baseline comparison the harness prepares a private jail with the selected
Core, copies of fixed native commands/libraries, and a static ps failure fixture.
Native mode executes the jail's copy of the actual ps. Initial execute denial
produces missing/null facts through the actual API/CLI. Timeout, malformed state
and permission denial after success produce explicit stale status, retain the
original rows/fact interval, expose a later attempt and preserve old selection.
Timeout's service-attempt duration passes its two-to-six-second assertion.
Recovery in the same Core rechecks independent counts; sequential refreshes evict
a retained generation with explicit API/CLI expiry and no fallback. Core restart
changes the namespace and refuses an old generation. Auth, method/body, paging,
name/PID/probe and literal selector boundaries refuse invalid requests. The actual
CLI consumes one independently served selected response, makes one request and
emits identical bytes.

All product and native count-reader processes run with UID/GID 32767 and no
supplementary groups. Only owned fixture setup, private-jail modes/permissions,
and process supervision require the disposable root controller. The jail lives on the root filesystem because the pinned
guest mounts `/home` with `nodev`, which blocks the fixture's null device. The guest's
`/bin/ps` is never replaced, chmodded or removed. Original ps and jail image hashes,
execute permission, native mode and credential removal pass restoration checks.
Owned Core shuts down/reaps and its listener is reusable; the C supervisor reaps
all five owned fixture children and verifies their names disappear. Configuration,
PF, forwarding switches, route topology and service-name set remain unchanged;
bootstrap-key rejection, VM teardown and immutable image verification pass.
Route activity counters are excluded from topology equality.

The first attempt at `35fce0b09f58ae1f6a3bf205c91906ce3268c285` was interrupted during native preparation before
probes to correct a shared source-closure guard for the expanded candidate map.
It supplies no native qualification. A second attempt at
`e766e360ce33b6b890d4153b4f04cee1fbcd418c` failed during fixture compilation:
OpenBSD process headers required signal types to be declared first. No acceptance
probe ran in either attempt. The runner's finally path stopped QEMU and verified
the immutable image. A subsequent attempt at `b4e16942d76306a8d61085e90fc71cebc784dc4a` passed the
ordinary and PF groups but failed service bootstrap on the `nodev` home
filesystem; fixture restoration, snapshots and VM disposal still passed. An
intermediate diagnostic attempt at `2155c17bf313d766e107595a80b8a91684d42947` was stopped before probes after a
read-only mount inspection confirmed that cause. The final candidate moves only
the disposable jail to the device-capable root filesystem and passed.

No new browser-engine execution, actual native service-to-browser composition,
full appearance/accessibility, functional health/enablement, production confinement
or installation, sustained process population/churn, RSS/CPU/fd/child budgets,
independent packet-forwarding continuity, hardware performance or full M1 claim
follows from this scoped pass. Parent Core #42 and broader phase gates remain open.
No live fiber appliance or NAS/compute host was used or changed.
