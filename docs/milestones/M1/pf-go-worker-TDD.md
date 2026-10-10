# Jailed Go/CGo PF rule worker Test Design

Date: 2026-10-10. Scope: [ADR 0015](../../adr/0015-jailed-go-pf-rule-worker.md).

| ID | Exercise | Required result |
|---|---|---|
| GO-WORKER-01 | Static native AMD64 ELF and actual Go/CGo jail startup | No interpreter/dynamic segment; main-labelled counters match independent per-number pfctl bounds with nonzero loopback fixture |
| GO-WORKER-02 | Wrong readable character device, pipe and missing descriptor 3 | Startup exits without facts; no arbitrary FD/path/ioctl input; inherited capability consumed only once |
| GO-WORKER-03 | Output closed but direct child stalls; exited parent leaves pipe-holding descendant | Three-second deadline kills owned group; direct child reaped; group disappears; EOF/exit are independent |
| GO-WORKER-04 | Fork until hard NPROC refusal, output overflow, failed exit, invalid successful frame and later normal worker | EAGAIN under NPROC 32; bounded group cleanup; strict frame refusal; subsequent actual collector works |
| GO-WORKER-05 | Typed view/read/close/pledge failures | Capability closure attempted on every path; close precedes pledge/encoding; no partial frame |
| GO-WORKER-06 | uint64 max/above 2^53, duplicate labels, number holes, empty array, 512 maximally escaped labels | Exact round-trip and honest scope/empty success; worst-case complete frame fits 512 KiB |
| GO-WORKER-07 | Duplicate/missing/unknown/null keys, UTF-8/surrogate/number errors, trailing/noncanonical JSON, 513/4097 bounds | Decoder/encoder refuse without facts; race and bounded frame fuzz pass |
| GO-WORKER-08 | Static ELF/refusal/source-transfer/receipt regressions | No dynamic/truncated/unsupported ELF qualification; no credential transfer; all named prior and current outcomes/source/isolation gates mandatory |
| GO-WORKER-09 | Existing binding/helper/read-only/rule/C-worker groups and snapshots | No regression, no configuration/forwarding/service/route-topology change; rotated bootstrap rejected; VM/base/source closure verified |

Native qualification uses a signed clean candidate on isolated OpenBSD 7.9 AMD64.
Require exact source/binary/kernel/header hashes and every named outcome; private
raw diagnostics never enter published receipts. Portable tests qualify lifecycle,
canonical validation and unsupported one-shot refusal only, not the native ABI.
The prepared fixture jail contains only static Go worker and static C failure
executable. No libraries, devices, configuration, shell or host mounts are added.

Production startup path/jail validation, caller transport/descriptor admission,
adversarial group escape, uninterruptible kernel-hang recovery, singleton ownership,
public rules/cache/API/CLI/Console, performance and full M1 acceptance remain open.
