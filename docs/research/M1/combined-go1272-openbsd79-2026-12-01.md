# Go 1.27.2 on OpenBSD 7.9 amd64

The native checks below ran on disposable QEMU guests using the pinned
OpenBSD 7.9 base image and Go 1.27.2 toolchain. The combined repository
revision is `64252e3e24826689c3106446a32ef7a25adc5931`.
The OpenBSD 8.0 installer package uses a separate native toolchain.

**Open merge gate.** The independent native rule suite exited 1 on both runs.
Its second run passed the earlier caller stage and stopped later during the
failed-dispatch interlock check. The reports do not identify which condition
failed in either group. All seven independent forwarding profiles passed.

## Results at the corrected revision

| Check | Result | SHA-256 of the retained native receipt |
| --- | --- | --- |
| Native service names and process census | Pass | `577b9f27139809e185a70be788067ce5aceada8858fcbc7da15bd2642b574c4d` |
| Core time service | Pass | `bf797cb22698c987ba350049c839d24176028d6d70c0b30f96757441124f2bd2` |
| Time status in the CLI and Console | Pass | `0c176d1268f32de84141c3c962ba0d0908028cf4457c88926f90f9c735970189` |
| History, clocks and recovery | Pass | `51100f55c68fd6c8c584adb5b4221b3af00c1e0ae01172d81f6b015c2500a473` |
| Resources and independent PF reads | Pass | `27fffb2dd3a9f66b659b4a70ec8a625f4f0a2fe2ef32322776ec8c4f250df95c` |
| Forwarding through Console restart | Pass | `441da68fe1fc5c23f62180da2d6e356417c3942d52a91d90dfcdf569826b940f` |
| Forwarding through PF helper restart | Pass | `7908018dc9794e7d1404074f372cee85e50e3d2197ddb3d5bb6f10d3b8108a47` |
| Forwarding through rule listener restart | Pass | `c8dc037e9488e1d722ee06a4e49b29a5da855b896340795d4bd0527bf9c902ca` |
| Forwarding during interrupted rule admission | Pass | `49d4dd35393550a5e22a6e937decc62472f8271e048c4660dc97c1d2d5186c8b` |
| Forwarding during active worker interruption | Pass | `cc0165846050b3d26c91e165945f3d3db520303d578323ae418ed39fb2a39726` |
| Forwarding through time-service restart | Pass | `a2a7e2f133945db53debc7f53349c3e36ce017551b998ffbb4aa7617a34ff14c` |
| Independent rule suite, first run | Fail | `4db27c668b403d05997105d603442e7de03aec61a5b62f2111a19928ad8521f2` |
| Independent rule suite, unchanged retry | Fail | `c88137ccaa23d32981ebbf3039ae1209f1916f537d24b40670f228ecedc82423` |

The resource pilot recorded 30,617,600 bytes of combined warm RSS.
For 200 requests of each kind, the 95th-percentile latency was 46.68 ms
for a full page and 40.97 ms for a fragment. Accounted CPU consumed
1.3427–1.3432% of one CPU over five minutes. Collection advanced 30
generations. These measurements describe the emulated guest.

## Earlier attempts

The initial service-name census lost three process names between snapshots.
The corrected fixture waited for evidence that the stock kernel had
finished relinking during the current boot before taking the first snapshot.
Both full census hashes then matched. The first history run failed its
child-process check. An unchanged retry passed all 34 history groups and
restored the clock. The host slept during that retry. The receipt gives
no per-probe timestamps for locating either sleep within the run.

The first time-service run failed the stall case during a series of host
sleeps. The unchanged test passed during a normal wake session, including
all 14 checks. The earlier receipt cannot identify which stale-status field
failed. In the disconnected guest, the independent time observations agreed
that the clock was unsynchronized.

The first independent rules run passed 186 component tests, 19 read groups
and 10 worker groups. Its combined caller check failed with no breakdown by
child or cleanup step. The three preceding individual caller checks passed.
The unchanged retry ran after the other Arxwall VMs stopped. It reached
`rules-failed-dispatch-preserves-interlock`. That label covers multiple
fixture operations and product assertions. The receipt retained only the
group name and exit status. Both runs preserved their source, snapshots
and base image and shut down their guests. Neither run recorded a host sleep.

The follow-up fixture reports fixed failure labels for caller preparation,
result validation and cleanup. The failed-dispatch test now takes its
comparison page after the healthy listener has stopped and any collection in
flight has finished. A periodic refresh could previously advance the counters
after the expected page was saved. This race can produce a false mismatch.
The two earlier reports do not establish which assertion actually failed.
The original rule-suite acceptance criteria and deadlines still apply.

## Coverage from the earlier revision

The retained Core rule-observation and Core forwarding runs used
`a1d14e2e0fd1e69e0037a8a257f233e7558e9fa5`. All input files selected
by their controllers have the same content at the corrected revision.
Core forwarding initially timed out during SSH setup. The subsequent
run passed both established and new IPv4 and IPv6 traffic through a Core
restart. The earlier combined portable checks and their inputs are recorded
in the [November receipt](combined-go1272-openbsd79-2026-11-29.json).
