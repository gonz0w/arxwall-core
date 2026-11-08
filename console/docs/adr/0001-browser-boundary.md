# Local browser boundary and first observation pages

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [M1 Test Design](../milestones/M1-TDD.md),
[development startup](../engineering/console-startup.md).

Implement an independent standard-library consumer of Core's published v1 JSON
contract. Never import Core internals or execute native commands in Console.
Use a fixed literal loopback endpoint/authority and private Core credential file;
disable proxies, redirects, compression and cookie forwarding. Bound requests to
six seconds, headers to 8192 bytes and responses to two MiB. Validate versions,
selected generation/cursor identity, section/page shape and canonical uint64
strings. Unknown status values are displayed explicitly rather than mapped to
success. Expiry never falls back to a newer generation.

Browser authority is a separate random 256-bit console.token, created exclusively
in an existing owner-only 0700 directory. Core's credential never enters HTML,
forms, URLs or browser cookies. Private loading inspects the final entry with
Lstat and verifies the opened file is the same regular inode, owner/mode/link/size
and canonical token. Go's os.Root may resolve internal symlinks despite the passed
no-follow flag; do not rely on that flag alone. The same discovered Core loader
gap receives its own fix and regression test.

Use signed stateless pre-login CSRF cookies/forms with a five-minute lifetime and
a process-random HMAC key. Sessions use random opaque cookies, hashed server
lookup keys and independent CSRF tokens. Rotate at login, revoke on logout and
discard on restart. Cap sessions at 64, inactivity at twenty minutes and absolute
age at eight hours. Clock reversal invalidates affected sessions. Reclaim expired
entries without evicting live sessions. Login shares burst ten/refill 0.5 per
second; an exhausted login bucket does not block existing sessions. There is no
per-IP map, user/role model or hot token rotation.

Require exact literal listener Host, origin-form paths and same-origin POST
Origin plus CSRF. Refuse cross-site/same-site Fetch Metadata requests. Cookies
are host-only, HttpOnly, SameSite=Strict and Path=/. Secure is deliberately false
only for the explicitly enabled loopback HTTP development profile. Remote access
uses an operator-owned SSH tunnel. Public HTTPS/roles remain later work; do not
derive authority/transport from proxy headers. Responses are no-store, escaped Go
templates with strict CSP and a same-origin referrer policy; forms cap at four
KiB. Connections/handlers cap at 64/32. HTTP header/read/write/idle timeouts are
3/8/10/15 seconds. The [Fetch Standard](https://fetch.spec.whatwg.org/#append-a-request-origin-header)
sets an ordinary form POST's Origin to null under no-referrer. Same-origin
preserves the required local Origin while withholding cross-origin referrers;
null Origin remains refused. Credentials never belong in a URL.

Deliver full HTML Overview, Networks/Routes, Traffic and System views first,
with honest Access/VPN capability gaps. Each fact page reads one Core operation
and generation. Refresh only queues Core collection. Retain Horvium's BSD Classic
CSS tokens/layout with provenance and license. This increment contains no
JavaScript; local pinned HTMX and accessible counter charts follow once history
and continuity semantics exist. Full native inventory/Console/Conformance and
accessibility acceptance remain separate from component evidence.
