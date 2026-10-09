# Public history read transport

Status: Proposed implementation candidate. Date: 2026-10-09.
Related: [contract](../contracts/history-v1.md),
[Test Design](../milestones/M1/history-management-TDD.md),
[cache decision](0011-counter-history-cache.md).

Expose the bounded internal cache through one authenticated GET and one-response
CLI history operation. Required interface and optional generation select cached
observations only. Existing loopback/browser/credential/admission protections
precede selection. Add no collector, privilege, runtime dependency or mutation.

Return observation metadata, independent interface/counter section summaries and
ordered samples. Preserve exact uint64 totals/deltas/elapsed nanoseconds as
decimal strings, distinct intervals and null gaps. Do not normalize into floating
point throughput. Pending, expiry, absent names and internal failures retain
distinct fixed errors. Reject duplicate/unknown/page selectors before cache
access. The CLI uses the public fixed endpoint and outputs original JSON without
retries, selected-name fallback or generation changes. Capability true means
transport exists, independently of successful native observations.

Synthetic public vectors and API/CLI tests cover full-width values, zero and
reset/error/gap states. Native qualification separately runs CGo Core and
compiled CLI as nobody on isolated OpenBSD. A standard-library-only HTTP probe
compares two real history points to raw counter/interface pages at those exact
generations, independently derives unsigned differences and completion timing,
checks pinned reads/CLI agreement, then proves restart expiry. It emits fixed
assertion names only. Require complete mandatory results, unchanged source and
isolation/teardown comparisons before publishing qualification.

Native synthetic tests do not prove induced resets or recreation. Identity and
wall-clock limitations remain explicit. Console charts, independent forwarding,
service confinement, hardware and combined resource/performance acceptance
remain separate work.
