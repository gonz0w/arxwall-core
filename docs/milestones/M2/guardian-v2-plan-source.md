# V2 plan, authorization and repeated-job source

Source delivery for [Core #45](https://github.com/gonz0w/arxwall-core/issues/45)
and [#47](https://github.com/gonz0w/arxwall-core/issues/47), within held Draft104.
Fresh commissioning remains [#63](https://github.com/gonz0w/arxwall-core/issues/63).
This implements the private consumer path, not a usable installed firewall.
Installed and boot admission still refuse unconditionally. The fresh-profile
boot entry now selects only the initial V2 B/sequence0 constructor, with no V1
fallback or pending/restart reconstruction. No native effects or CI were executed.

## Connected behavior

The original install owner retains its actual V2 store, enrollment, selected
material and fixed-loader/read-ticket lifetime. The source-only V2 initial boot
constructor requires an exact initial B/sequence0 selection and unchanged initial
enrollment. Those bytes do not establish a fresh target, absent old producer or
exclusive writer. Missing real admission providers remain refusal gates.

`install_plan_begin` accepts only the bounded ARXCQ01 policy/declared-facts request
and a 64-character lowercase hexadecimal nonzero idempotency key. It obtains the
actual current selector and protected verifier, captures the fixed native and
topology DATA, generates four server-owned identities, and starts the actual
fixed compiler attempt. No supplied ID, PF text, context receipt, descriptor or
caller proof can create the plan. Identity collisions, changed context, unsupported
observations, incomplete compiler output and expiry refuse. The five-minute plan
deadline and monotonic high-water observations never reset on review/reissue.

The private normalized request is exactly SHA256 of the concatenation:

```text
"arxwall-preapply-request-v2\n"
u32be(canonical_policy_length) || u32be(declared_facts_length)
canonical_policy || declared_facts
expected_selector_digest[32] || native_binding[32] || topology_binding[32]
0x01 /* apply */ || 0x01 /* disconnect all states */
```

The key binding is SHA256 of `"arxwall-preapply-key-v1\n"`, u32be(64), then
the exact 64 ASCII key bytes. It does not decode them into 32 bytes. These are
private protocol bindings; this source does not implement the public HTTP
idempotency/lookup response contract.

The actual preapply owner uses the same retained plan, compiler bytes, enrolled
operator verifier and confirmed-map ingress. Its bounded review authenticates
before policy disclosure. A matching result is insufficient until the original
child has exited zero, been reaped and all its descriptors have known retirement.
The nontransferable grant is consumed before the first preparation write. A
short write or uncertain publication keeps it spent and retains the original
unsafe owner. Compiler material is released only after the actual V2 store has
copied and checked it. Authentication/child budgets remain shared with the
distinct postactivation LAN confirmation; no budget refill is introduced.

The actual pending selector, preauthenticated IDs and same resource job feed the
existing prearm/activation path. Old-reader retirement precedes watchdog arming.
CF and RF settlement interleave the four actual durable store operations with
the existing watchdog progress stages. Only known own publication advances the
same owner's expected selector. Timely postactivation confirmation still admits
durable settlement after the original 120 seconds; no competing rollback starts.

At known settlement the same actual selected PF map is carried into the next job;
unselected readers and known prior selected borrows retire once. A new job never
resets old PID, ticket, FD, close or unknown histories. Full shutdown uses a
different predicate from clean-mapped retention. Failed preauthorization plans
can retire only their original compiler after known physical retirement; consumed
or uncertain preparation never becomes a new apply. Bounded runtime retention
keeps records for at least 24 hours and preserves selected, referenced, replay
and unknown state. Development
evidence is outside that policy.

## Evidence and limits

Independent public-literal hash expectations precede the consumer tests. The
combined fixture exercises actual `install.c`, `store-v2.c`, pending/initial
parsers and watchdog state transitions for CF→CF, CF→RF and RF→CF. It covers grant
refusal before writes, consumed short-write failure, backward prepared clock,
expiry/context drift, pending/failed compiler ownership and unknown cleanup.
Every product OS, process, filesystem, PF, authentication, compiler and observed
context boundary in that fixture is intercepted. It is consumer integration
evidence, not positive producer, native crash, TLS or physical ownership proof.

The compiler, preapply/LAN, leaf parser and observed-context source components
have their own focused checks and independent review. Legacy install/protocol
fixtures remain unchanged in meaning and are rerun against the combined source.
The complete production host link is built but never executed; host refusal
branches cannot qualify OpenBSD ABI, base cryptography or runtime behavior.
The source package link includes the actual new modules without opening any gate.

## Finite remaining integration and acceptance

1. The [explicit03 writer](guardian-v2-commission-source.md) source now supplies
   V2 initial placement and the fresh-profile boot entry selects its initial
   reader. First-boot authority must still come from the approved actual offline
   target owner. V2 pending/restart recovery and qualified boot epoch/old-producer
   lineage remain missing. No V1 migration, byte-based freshness or restart
   authority is inferred.
2. Compare/generate compiler facts against actual interface/address/route semantics.
   The new fingerprints bind observations but do not establish that supplied facts
   describe the kernel. Full installed-policy authority remains mandatory.
3. Complete the fixed typed Core-to-guardian intent/service composition and public
   plan/apply/status/idempotency contract using these private owners. Core remains
   a relay and receives neither administrator secret nor autonomous activation.
4. Qualify actual fixed compiler/verifier/loader/account/TLS custody, supported
   topology/PF operations, aggregate resource limits, watchdog hardware and reset,
   storage/crash recovery, boot, LAN confirmation and forwarding on a disposable
   target. The retained source ABI is 7.9/amd64; it refuses 8.0, so the 8.0 appliance
   profile needs its own pin/port and acceptance. No claim of 8.0 support follows.

These are explicit remaining product providers and acceptance gates, not permission
to add another authority framework. Native/capture/security/credential/deployment
effects and Draft104 publication-triggered self-hosted CI remain held. PF#97 and
historical unknown descendant-retirement evidence remain preserved.
