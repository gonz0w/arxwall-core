# Loopback management contract and backend authentication

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [contract](../contracts/management-v1.md),
[M1 engineering](../milestones/M1/EDD.md),
[Test Design](../milestones/M1/management-TDD.md).

Implement a standard-library HTTP component over the shared observation cache.
Use explicit wire types, versioned fixed operations and generation-bound paging;
do not serialize internal inventory structs as an accidental public contract.
Expose raw counter totals separately so an interface page does not imply separate
native reads share atomic identity/time. Preserve uint64 totals as decimal strings.
Report PF integration as not_implemented until the fixed helper client is composed.

Authenticate machine clients with a local 256-bit random bearer credential,
owner-only bootstrap file, verifier-only Core state and constant-time comparison.
Require exact loopback Host and reject browser Origin/Fetch Metadata requests.
Do not issue Core browser sessions. Console owns browser session/CSRF/login policy
independently; its backend alone holds the Core credential. This deliberately
narrows the Core HTTP boundary while retaining the M1 browser requirements for
Console. Bootstrap replacement/restart is manual revocation, not a hot rotation API.

Root startup, unsafe bind requests, credential file symlinks/type/link/mode/owner
violations and ambiguous authorization/query fields fail closed. Bound connection,
handler, request/response, timeout, failure-throttle and refresh resources without
per-client maps or queued native operations. HTTP has no access log or raw error
diagnostics. Detailed resource/error/absence policy lives in the public contract.

No third-party runtime library, native mutation, persistent service or complete
product executable is introduced. Public startup/inherited-descriptor hygiene,
process confinement, native collector/PF/cache integration, browser sessions,
independent Conformance, forwarding/restart and hardware performance remain open.
Qualify the API with synthetic observations and real private loopback sockets as
nobody on a disposable OpenBSD guest, plus a required separate root-refusal probe.
Record exact source/binary/kernel and limited no-change snapshots. These component
tests do not establish a supported live gateway management product.
