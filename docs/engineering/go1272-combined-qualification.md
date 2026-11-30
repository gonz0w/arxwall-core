# Combined Go 1.27.2 qualification

Owning work: Core [#89](https://github.com/gonz0w/arxwall-core/issues/89),
candidate [#90](https://github.com/gonz0w/arxwall-core/pull/90).
Date: 2026-11-29. Status: portable and partial native results recorded; qualification continues.

The owner requested integration of #90 and explicitly authorized isolated local
QEMU qualification on OpenBSD 7.9/8.0 with VNC off. The lead owns tracker updates,
publication and merge. This decision supersedes the old packet's native hold only
for this bounded qualification; it does not grant release or appliance authority.
The [historical paired packet](paired-go1272-qualification.md) and its failed,
missing and portable observations retain their original source boundaries.

The new combined candidate merges Core main `997db71185eec288ade9ba260d318e2b1714b254`
and the reviewed #161 topic `b8c95fc` into the exact Core #90 head
`70282feb7cb5c286c9866e8d015204731e668649`. It applies the original Console #35
`3f80f61911cf18a06996df099599786763956abc` and Conformance #102
`8b782b47d33e8a4eaf0817f34112e21e52d3ccb5` changes to their combined modules.
The consolidated development-guide context is retained with the same Go pin
wording change. Original security-review documents and the Conformance
compiler-identity assertion update are preserved. Existing product changes and
the separate native package recipe's Go 1.27.3 selection remain intact.
All three original contributor signatures verified against the existing trusted
signer record; the integration commit uses the normal hooks, SSH signing and DCO.

## Inputs and execution bounds

Use the normal committed `tools/native-vm.json` 7.9 AMD64 profile and original
controllers unchanged: QEMU 11.1.1, TCG, four CPUs, 4096 MiB, snapshot mode,
display/monitor disabled, restricted user networking with loopback SSH only,
no host mount and no VNC. The immutable 7.9 base SHA-256 is
`84bd3eb636fdcfbb10f710ffd9b65cd056f31bc0b3560cd9ae4630074f86b062`.
The authenticated source and bootstrap asset pins remain in that profile.
Record actual guest patch lineage rather than inferring current errata coverage.

The admitted native compiler archive is Go 1.27.2 OpenBSD AMD64, SHA-256
`ab74a2b31761a8c34e9a1059b0f9c82a7db42780fde4e35bac270758d45816a1`.
The existing pinned host Go 1.27.2 compiler is reused for portable checks.
Native cache inputs are regular private copies/reflinks, never hard links or
symlinks to mutable originals. Original labs, source candidates and credentials
are untouched. Only the original controller rotates its disposable guest
bootstrap authority and creates run-owned keys, processes and sockets.

Select profiles individually after reading their actual test contracts. Start
with `tools/native-startup.py`, preserving its compile-only versus runtime
distinctions, root refusal, ordinary authentication, native observations,
signal shutdown/restart, snapshots and teardown assertions. Keep original
1800-second native build, 900-second boot and per-command deadlines, output
limits and process-group ownership. No exploit development, exploit reproduction
or simulated intrusion belongs in this campaign. Original required assertions
are never removed to obtain a pass. A profile requiring unavailable inputs or
out-of-scope checks remains blocked, with its reason recorded.

One attempt per selected profile precedes inspection. A failure, input drift or
required assertion gap stops dependent execution; substantial source changes or
another costly attempt return to the lead. Remaining read/rule/named/ntpd,
history/forwarding and resource profiles need their own unchanged-controller
results before the paired native gate can pass. 8.0 evidence, browser acceptance,
soak/hardware, full M1 and release qualification remain separate.

## Evidence and retention

The isolated source is `worktrees/issue89-qualify`; private run evidence belongs
under `m2-openbsd80-lab/merge-console-batch/go-qualification` and its owned
ignored `.tools` directories. Bind receipts to the integration commit, actual
source hashes, compiler/base/controller identities, logs and exit status.
Publish compact sanitized observations only; credentials and raw diagnostics
remain private. Passed, failed, unavailable and unrun results stay distinct.

The combined output budget is 20 GB allocated plus a 2 GB planned peak within
that budget, retaining at least 200 GB free. The preflight observed 3.04 GB
allocated and 753.7 GB free before execution. Original controllers remove their
owned temporary snapshot state on exit and verify base invariance. Preserve
compact useful receipts and unfinished failures; cleanup of retained recovery
inputs requires the owning work's disposition. No cache purge is authorized.

## Results at the tested combined revision

The [source-bound qualification receipt](../research/M1/combined-go1272-openbsd79-2026-11-29.json)
records compiler, source, input and controller identities. The aggregate portable
checks passed, including all three Go modules, local composition, named consumers
and chart fixture checks. On the isolated OpenBSD 7.9 amd64 fixture, the ntpd
consumer and resource/read controllers completed with their original assertions.
The receipt records the actual daemon predicate, root refusal, unprivileged
startup, PF and read observations, preservation checks and teardown.

The resource measurements apply to the emulated pilot. Remaining native
qualification is tracked on [Core #90](https://github.com/gonz0w/arxwall-core/pull/90).
