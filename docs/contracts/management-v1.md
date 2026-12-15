# Management API v1

Status: Proposed implemented component contract. Date: 2026-10-08.
Related: [ADR 0008](../adr/0008-management-boundary.md),
[Test Design](../milestones/M1/management-TDD.md).

This is the shared JSON backend transport for the future CLI and Console. No
product executable, browser login or Console consumer is delivered in this PR.
The API component has a fixed native collector behind the cache; HTTP reads never
execute commands. [ADR 0010](../adr/0010-pf-cache-management.md) adds explicit
aggregate PF composition. [History v1](history-v1.md) adds cached per-interface
totals/deltas/gaps. [PF rule observations v1](pf-rules-v1.md) adds explicit
fixed-listener composition and separately paged labelled counters.

## Transport and authority

The development listener accepts literal loopback IPv4/IPv6 only. Refuse wildcard,
hostname, scoped and IPv4-mapped IPv6 bind requests. The exact actual listener
authority, including port and IPv6 brackets, must match Host. Refuse absolute-form
proxy request targets. Remote development uses an operator-managed SSH tunnel to
the same authority. This component serves HTTP; public HTTPS is later work.
If a tunnel uses a different local port, the backend client must still send the
trusted Core listener authority in Host rather than forwarding a browser's Host.

Every request, including health and unknown resources, requires exactly one
`Authorization: Bearer <token>` header. The token has 256 random bits, encoded as
43 canonical unpadded base64url characters. Core keeps a SHA-256 verifier and uses
constant-time verification. Cookies, query credentials and credentials in URLs
are not accepted. Responses never contain credentials. There is no access log;
the component suppresses default HTTP diagnostics. A later diagnostic design must
preserve redaction without exposing request headers or private observations.

Bootstrap creates `management.token` exclusively in an existing, process-owned
0700 absolute directory, with mode 0600 and a trailing newline. Load requires the
same owner, regular file, mode, size, canonical token and single link. Final file
symlinks and FIFO/device files are refused; directory identity is checked through
an opened root. Never overwrite a credential implicitly. To revoke, stop Core,
replace the credential, update backend clients securely, and restart. Existing
in-memory verifiers are not hot-reloaded. Root management startup is refused.

Core refuses any Origin or Sec-Fetch-Site/Mode/Dest header, including an empty
Origin. No CORS permission or browser cookie is issued. Browser authentication,
bounded sessions, login throttling, cookie flags, Host/Origin and CSRF protections
belong to Console's separate boundary and remain unimplemented. Console must keep
the Core credential entirely in its backend, never in HTML, URLs or browser JS.

## Operations

| Method/path | Result |
|---|---|
| GET `/api/v1/status` | Version, pending/collecting/stopped health, nullable observation metadata and implemented feature flags |
| GET `/api/v1/observations/current` | Observation metadata, OS facts and section summaries; lists are paged separately |
| GET `/api/v1/observations/current/interfaces` | One interface/address page and section status |
| GET `/api/v1/observations/current/counters` | One raw byte-counter page and section status; no rates or lifetime assumptions |
| GET `/api/v1/observations/current/routes` | Combined IPv4 then IPv6 page, independent family statuses and a completeness flag |
| GET `/api/v1/observations/current/pf` | Configured aggregate PF section at the selected generation; otherwise existing 501 `not_implemented` |
| GET `/api/v1/observations/current/history` | Required interface and optional generation; bounded cached samples with exact totals/deltas and explicit gaps |
| GET `/api/v1/observations/current/pf-rules` | Configured labelled main-ruleset counter page, scope and independent section status |
| GET `/api/v1/gateway-review` | [Draft defaults](gateway-review-v1.md) without observed or live state |
| POST `/api/v1/gateway-review` | Stateless [draft review](gateway-review-v1.md) with the backend marker and bounded JSON body |
| POST `/api/v1/refresh` | 202 `scheduled` or `coalesced`; requires `X-Arxwall-Request: 1`; no query or body; never changes host configuration |

Status accepts no query. Current accepts optional `generation`; list routes accept
`generation`, `limit`, or a sole `cursor` as specified below. PF permits generation
syntax; without an attached helper client it returns not_implemented before
reading the cache. Unknown query names,
duplicates, empty/invalid selectors, encoded paths and transfer encoding
are refused. Only the gateway review POST accepts a request body. Methods are exact; HEAD and OPTIONS are not aliases. Status
`implemented.inventory=true` means code exists, not that the native profile is
available: actual section latest_status values convey availability and failures.
`implemented.pf=true` means aggregate read transport is explicitly configured;
it does not claim successful collection, rule counters or effective enforcement.
`implemented.counter_history=true` means history transport exists; actual native
availability still depends on statuses. History permits its required interface
and optional generation only, with no limit/cursor.
`implemented.pf_rules=true` means the fixed rule listener client is configured;
it does not claim current listener health. Its separate pages use the ordinary
list selectors and its optional `pf_rules` summary omits rows.

When PF is configured, the summary adds a `pf` section. The PF endpoint returns
`{version,observation,pf}` with that same section and accepts only optional
`generation`; limit/cursor are refused. Facts are `{enabled: boolean,
state_count: canonical uint64 decimal string}`. The section count is one aggregate
object when known, not its state count. Missing facts/count/fact times are null;
successful disabled/zero facts remain valid. Helper disappearance/denial/timeout/
malformed output retains prior facts as stale, with separate new attempt times.
Generation expiry remains 410 with no fallback. Unconfigured summaries omit this
additive section and preserve the published existing examples unchanged.
The [PF examples](pf-v1-examples.json) use synthetic public facts for genuine
disabled/zero success, uint64 precision, retained stale facts and first failure.

## JSON fields and absence

Every application JSON response has integer `version: 1`. Object names use
lowercase snake_case. Consumers must check the version, ignore future additive
fields, and handle unknown status/error values honestly. Breaking changes require
a new API version. Times are UTC RFC3339 with optional nanosecond precision.

Observation metadata fields: `generation`, `started`, `completed`, `as_of`,
`collecting`, `stopped`, `routing_table`. Generation is 32 lowercase hex context
characters, a dot, and a canonical positive decimal sequence. It is an opaque,
ephemeral identifier, not an authentication secret. Context changes on cache
restart; eight generations are retained. AsOf/health/freshness are read-time
projections; observation facts and collection intervals remain bound to the ID.

Each section has `state` (ready/stale/missing), `latest_status`, `attempt_started`,
`attempt_completed`, nullable `facts_started`, `facts_completed`, and `count`.
Latest status is ready/unsupported/permission-denied/timeout/malformed-output/
limit-exceeded/native-error/canceled/not-collected. Retained successes can be stale
after a failed attempt or after thirty seconds. Never relabel their timestamps as
the latest attempt. Missing sections have null fact times/count. OS also has
nullable `facts` with name/release/architecture; OS count is one when facts exist.

Interfaces: name/index/flags/nullable mtu/routing_domain/addresses. Addresses have
ip/prefix_length. Name/index identify a read, not proof of interface lifetime.
Counters: name/mtu/received_bytes/sent_bytes. Routes: family (4 or 6), destination
(canonical CIDR), destination_zone, gateway, flags, references, uses, nullable mtu
and mtu_locked, priority, interface. Route topology is table zero in this profile.
Every uint64 total (`received_bytes`, `sent_bytes`, `references`, `uses`) is a
canonical unsigned decimal **string** to preserve precision in browser clients.
Smaller bounded integers are JSON numbers. Unknown optional native values are
null, not zero or false. Native display flags are observations, not policy claims.

Summary root: version/observation/os/interfaces/counters/ipv4_routes/ipv6_routes.
Interface and counter page roots: version/observation/section/page. Routes root:
version/observation/ipv4/ipv6/complete/page. Complete is true only when both family
fact lists exist, including retained stale facts; inspect each family's state.
When one family is missing, the page contains only known rows and complete=false.

## Pagination

Page fields: offset/limit/nullable total/nullable items/nullable next_cursor.
Default limit 100; canonical decimal values 1–500 accepted. No known facts means
total/items are null. A known empty list means total=0 and items=[]. A partial
route page total counts only known family rows; complete=false flags the gap.

Initial selection uses current, or a supplied generation. Each next_cursor binds
the resource, exact generation, next offset and original limit. Subsequent
requests use cursor alone; changing resource, adding generation or limit, or
using an expired ID is refused. Cursors are canonical base64url of bounded internal
selection text; they are opaque convenience selectors, not signed authorization.
Clients may replay retained pages. Never fall back to current after expiry.

## Errors and resource bounds

Errors are fixed text with `{version:1,error:{code,message}}`, no request reflection.

| HTTP | Code | Meaning |
|---|---|---|
| 400 | invalid_request / invalid_query | Invalid body, marker, path or selector |
| 401 | unauthorized | Missing/invalid credential; WWW-Authenticate Bearer |
| 403 | invalid_authority / browser_request_refused | Host/proxy/browser boundary denied |
| 404 | not_found | Authenticated unknown resource |
| 404 | interface_not_observed | Name not observed in the selected history window |
| 405 | method_not_allowed | Exact method required; Allow provided |
| 410 | generation_expired | Generation not retained, including prior cache contexts |
| 429 | busy / authentication_throttled / refresh_throttled | Bounded admission; throttle responses provide Retry-After |
| 500 | response_limit | Response encoding/size unavailable |
| 501 | not_implemented | Requested PF observer not configured for this instance |
| 503 | observation_pending / observation_unavailable / scheduler_stopped | First collection pending, unexpected cache failure, or stopped refresh owner |

Status returns 200 while pending, with observation=null. Ordinary reads return
503 while pending; callers may retry without causing collection. Application
responses set no-store, JSON content type, nosniff and restrictive CSP. Standard
HTTP parser failures (for example oversized headers) may use Go's non-JSON error
response; clients must not assume every transport error is an API envelope.

Accept at most 64 open connections and 32 concurrent handlers without an
application queue. Header/read/write/idle deadlines are 3/5/5/15 seconds;
MaxHeaderBytes is 8192 (Go's parser includes its standard buffer allowance).
Encoded responses cap at 2 MiB; selected inventory bounds cap prior allocations.
Queries cap at 512 bytes. Authentication failures share burst 20/refill 2 per
second; valid credentials remain usable when the failure bucket is exhausted.
Refresh shares burst 6/refill 0.6 per second. Limits are component policy, not
measured hardware performance or forwarding availability guarantees.

Published [examples](management-v1-examples.json) use synthetic public facts and
fixed placeholder generations. They contain no usable credential. Independent
Conformance, CLI/Console consumers, public startup and full M1 acceptance remain
subsequent qualification work.
