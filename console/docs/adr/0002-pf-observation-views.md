# ADR 0002: Consume aggregate PF observations in Console

Status: Proposed with implementation candidate. Date: 2026-10-09.
Related: [browser boundary](0001-browser-boundary.md),
[Test Design](../milestones/M1-TDD.md).

Consume Core's published aggregate PF v1 contract using independent Console DTOs.
Overview and System use the optional PF section in their single summary response;
Access uses the PF endpoint with optional exact generation. Overview's detail link
selects that same generation. No per-view follow-up read mixes sections or starts
collection, and no native operation belongs in Console.

Represent enabled as a nullable bool during decoding so absent/null is refused,
while genuine false remains Disabled. State count stays a canonical uint64 decimal
string. Known PF facts require aggregate count one and fact timestamps. Missing
facts require null count/times; ready/stale require facts. Refuse malformed values
and contradictory absence rather than invent disabled/zero observations.

Omitted/null PF in an unconfigured summary remains compatible with earlier Core.
Access preserves the existing 501 gap, with wording that the instance has no
configured observer. Exact selection, authentication and expiry handling remain
the existing backend/browser boundaries; PF pagination is refused before access.
Unknown additive fields are ignored. Unknown collection statuses are displayed
with an explicit uncertainty notice, never promoted to ready.

Full-page Go templates show last observed enabled status/state count, fact and
attempt intervals, and a visible retained-data notice. Enabled is a recorded
native fact, not proof of permitted traffic, enforcement health or safe exposure.
The established theme, keyboard/semantic HTML, no-JS and light/dark/reduced-motion
baseline remain in use. No chart, policy control or privileged startup is added.

Copy only published synthetic PF vectors with source revision/hash/license
provenance. Tests exercise the real backend HTTP reader through authenticated HTML,
including false/zero, maximum integer precision, stale/missing, unknown/escaped
status, generation mismatch/expiry, invalid selectors and unconfigured behavior.
Native component qualification runs the new tests alongside existing browser,
private-file, root-refusal and compiled lifecycle suites in a disposable VM.
It does not establish actual native PF-to-browser composition, forwarding
continuity, hardware budgets or full M1 acceptance.
