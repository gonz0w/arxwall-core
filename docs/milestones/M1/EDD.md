# M1 engineering design

Status: Proposed. Related: [PRD](PRD.md), [Test Design](TDD.md).

Explicit foreground development composition and CLI consumption are scoped by
[ADR 0009](../../adr/0009-development-startup-cli.md) and
[startup Test Design](startup-TDD.md). Native evidence for that flow does not
complete the service startup/confinement or browser acceptance requirements below.

## Processes and collection

Core's unprivileged management process owns authentication, collection scheduling
and the bounded observation cache. Console is a separate unprivileged client;
the CLI consumes the same public contract. A local native helper reads only the
agreed summaries. Fix exact absolute command paths and argv in the native spike;
never accept a shell or arbitrary executable. Strip inherited environment, use
bounded stdout/stderr, enforce deadline/process cleanup, and redact diagnostics.

The helper's Unix socket has private ownership/mode and verifies peer credentials
for each connection using an OpenBSD mechanism selected in the spike. The helper
rejects unknown operation IDs/fields, oversized requests, unexpected credentials,
ancillary descriptors and unauthorized users. It exposes no write operation.
Reject rather than guess when native formats are unsupported or malformed.

Collectors permit native reads for OS/host summaries, interface/address/counter
inventory, routes, PF aggregate status and labeled counters, and allowlisted base
service health. The [proposed service-presence packet](services/README.md) defines
an initial passive slice with explicitly unknown health/enablement; it does not
by itself satisfy functional health. The [functional-health proposal](service-health/README.md)
defines named evidence, a 12-service capability map and a bounded ntpd research
gate; it adds no runtime authority or endpoint. The later
[ntpd boundary proposal](../../adr/0024-ntpd-status-read-boundary.md) and
[exact named-check contract](../../contracts/service-checks-v1.md) require their
own maintainer review before implementation. Read only; exclude PF reload/flush, ifconfig
mutation, route change, rcctl enable/start/stop, sysctl writes and filesystem
configuration changes.

## Proposed public read contract

JSON under `/api/v1` is the shared management transport for M1. No external SDK
or compatibility with another project's API is implied.

| Operation | Contract |
|---|---|
| GET /api/v1/status | Management health, capability availability and latest generation metadata |
| GET /api/v1/observations/current | One immutable generation envelope, or explicit not-yet-collected status |
| GET /api/v1/observations/current/interfaces | Bounded interface/address/counter list from that generation |
| GET /api/v1/observations/current/counters | Separate raw counter page with its own read interval; no interface lifetime inference |
| GET /api/v1/observations/current/history | Required cached interface and optional exact generation; bounded raw samples/deltas and explicit continuity gaps under history v1 |
| GET /api/v1/observations/current/routes | Bounded route list |
| GET /api/v1/observations/current/pf | Aggregate PF status; no raw rules/secrets |
| GET /api/v1/observations/current/pf-rules | Independently timed labelled main-ruleset counter page and explicit scope under rule observations v1 |
| POST /api/v1/refresh | Request a coalesced observation; never mutate the host |

Exact JSON names/types, pagination, authentication transport between Console/Core,
error codes and example vectors are required by the contract PR before consumers
are implemented. This table fixes operation scope; it is not a finished wire schema.
The scoped [management v1 contract](../../contracts/management-v1.md) defines the
first implemented backend boundary. It serves interface and counter facts in
separate pages to preserve distinct collection intervals. Browser sessions remain
Console's boundary. Aggregate PF transport composition is scoped by
[ADR 0010](../../adr/0010-pf-cache-management.md). [ADR 0020](../../adr/0020-pf-rule-observations.md) and the
[rule observations contract](../../contracts/pf-rules-v1.md) add explicit fixed
listener composition and separate cached rule pages. Console consumption remains
subsequent work.
GET operations require authentication, including status. Refresh requires the
same authorization and request protections as other authenticated operations.

Each envelope has schema version, generation ID, collection start/completion,
section statuses and bounded values. Section status distinguishes ready, stale,
unsupported, permission-denied, timeout, malformed-output and limit-exceeded.
Pagination binds to an immutable generation; expired generations return an
explicit error instead of mixing values. Interface identity includes observation
context; disappearing/reappearing interfaces and counter decreases break the
throughput series. Never turn missing samples into zero traffic.

## Authentication and HTTP

Development listeners bind only to loopback, without port conventions hardcoded
into the product identity. Remote use is through an operator-managed SSH tunnel.
Generate a local random 256-bit bootstrap credential into an owner-only file;
store a verifier, compare in constant time and never print it in server logs.
Console-to-Core authentication and browser-to-Console sessions are separate
boundaries with no credential embedded in HTML or URL. Do not treat loopback as
sufficient authentication. Detailed transport vectors belong to the contract PR.

Sessions have bounded count, inactivity/absolute expiry, rotation on login and
revocation on logout. Use HttpOnly/SameSite cookies, strict Host/Origin checks,
CSRF protection for refresh/logout and login throttling. Set Secure for HTTPS
transport and document the constrained loopback development HTTP exception.
Startup rejects non-loopback bind requests. Remote HTTPS/roles require later design.

## Cache and failure behavior

At most one collection executes; refresh requests coalesce. Return cached data
with section timestamps during collection. Validate all parser lengths/integers
and detect native counter resets. Enforce PRD budgets on output and retained data.
Deadline terminates/reaps helper subprocess groups without leaking workers.
A restart clears ephemeral samples/sessions and marks fresh collection pending.
Helper failure yields partial/stale observation and cannot change native rules.
Collection/logging failures cannot block forwarding or trigger service restarts.

## UI and deployment

Console uses full Go-rendered pages plus pinned local HTMX and project-owned CSS.
M1 uses server-rendered SVG counter trends with equivalent textual/table data.
Follow the [UI baseline](../../ui/baseline.md). A clearly labeled fixture mode
supports local development but cannot imply native observation.

The subsequent [dashboard roadmap](../dashboard-roadmap.md) selects uPlot for
future enhancement while preserving full-page/no-JS evidence and exact tables.
Its [design targets](../../ui/dashboard-design.md) require a scoped approved
PRD/EDD/Test Design and applicable integration ADR. This planning reference does
not replace current SVG behavior or extend public history selectors/authority.

Run explicitly on disposable VMs without installing/enabling persistent services
for M1 acceptance. Package/service identities, init scripts, daemon startup,
durable storage and upgrades get later designs. Narrow pledge/unveil policies
must pass multi-threaded runtime/helper tests before any confinement claim.
