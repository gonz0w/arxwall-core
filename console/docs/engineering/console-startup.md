# Explicit Console development startup

Build with pinned tools and run Core using its development guide. Then, as the
same unprivileged identity with access to Core's private credential directory:

```sh
make build
mkdir -m 700 "$PWD/.tools/console-state"
.tools/build/arxwall-console init --state-dir "$PWD/.tools/console-state"
.tools/build/arxwall-console serve --development \
  --state-dir "$PWD/.tools/console-state" \
  --core-state-dir "/absolute/path/to/Core/private-state" \
  --core-endpoint 127.0.0.1:8181 --listen 127.0.0.1:8191
```

Open the printed literal loopback address. Read console.token locally from the
private Console directory and enter it in the password field. Keep it out of
logs, shell arguments, environment variables, commits and screenshots. It is
distinct from Core's management.token; that credential stays in Console's backend.
The server never prints either credential. `init` refuses existing files; `serve`
requires existing private state and the explicit development flag.

Console/Core directories must be absolute, owned by the process and mode 0700.
Credentials must be regular, single-link, owner-only mode-0600 files containing
43 canonical base64url characters and a newline. Relative in-directory symlinks
are refused too. Root and non-loopback listeners are refused. A missing or unsafe
credential prevents startup. Credentials are not created or replaced implicitly.

The development transport is local HTTP with host-only HttpOnly/SameSite=Strict
cookies; Secure is false for this explicit profile. Use SSH forwarding for remote
development. Preserve Console's original literal Host/Origin authority; a tunnel
at a different browser port requires a separately designed browser transport and
is not silently trusted. Core's backend may use a different tunnel port through
`--core-authority` with its original loopback IP:port. Public HTTPS is later work.

Full-page navigation/forms need no JavaScript. Reload view preserves the exact
URL selection and manually updates workspace with locally pinned HTMX when
JavaScript is available. It never queues collection. Request collection queues read collection,
then returns to the selected resource's current view. Exact retained-generation
links and opaque next-page cursors never silently fall back after expiry.
Missing/stale/unsupported sections retain their meaning and timestamps. Traffic
shows raw integer strings and selected-interface history charts with explicit gaps. Access/VPN expose
their implementation gaps explicitly, with no configuration actions.
When Core explicitly attaches its PF observer, Overview/System include the shared
PF section and Access displays its aggregate readings. The detail link selects
the same generation; expiry does not fall back. Without that observer, PF remains
unavailable. Last observed enabled/state-count facts are distinct from current
collection status and do not describe the effective access policy.

Access's Labelled rule counters link opens `/access/rules`. When Core explicitly
attaches its separate rule observer, this view consumes one cached public page,
with ordinary next-page links and optional exact generation. All six totals keep
integer precision; fact/attempt times, missing/stale states and main-labelled-only
scope remain visible. Unlabelled rules and nested anchors are excluded. Rule
numbers/labels are not identities across reloads; totals are not rates or proof
of protection. No policy control or observer startup/recovery belongs to Console.

SIGINT/SIGTERM stops the foreground server. Sessions are ephemeral, limited to
64, and expire after twenty minutes idle or eight hours absolute. Logout revokes
them; process restart clears all sessions/pre-login signatures. For credential
replacement, stop Console, remove console.token, initialize deliberately and
restart. Core credential replacement also requires restarting backend clients.

`make native-console` resolves Core from the product root and Console from
`console/`, at one clean signed candidate. Consolidation changes source paths,
not native qualification; fresh native admission and evidence are required. It reuses Core's pinned isolated VM and runs cross-built
Console/private-file/backend/command and Core management tests on OpenBSD 7.9
AMD64, with public synthetic vectors and separate root probes. This does not
install a service or qualify live gateway use. Complete service startup hygiene,
pledge/unveil, native inventory/browser composition and Conformance remain open.
