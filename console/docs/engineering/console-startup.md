# Explicit Console development startup

Use two terminals under the same unprivileged account. Start at the product
repository root with the pinned build tools available. In the first terminal,
follow [Run Core and its CLI in development](../../../docs/engineering/development-startup.md)
and leave Core listening on `127.0.0.1:8181`. In the second terminal, start
from the same repository root. On first use, build Console and create its
private browser credential.

```sh
cd console
make build
mkdir -m 700 "$PWD/.tools/console-state"
.tools/build/arxwall-console init --state-dir "$PWD/.tools/console-state"
```

For this and subsequent sessions, run the following from `console/`. If you
chose different Core state or port settings, substitute the values used by
the first terminal.

```sh
.tools/build/arxwall-console serve --development \
  --state-dir "$PWD/.tools/console-state" \
  --core-state-dir "$(cd ../.tools/development-state && pwd)" \
  --core-endpoint 127.0.0.1:8181 --listen 127.0.0.1:8191
```

Open **http://127.0.0.1:8191/** in your browser. Enter the contents of
`.tools/console-state/console.token` from the Console directory in the
**Console token** field. A successful sign-in opens **Overview**. Keep the token
out of logs, shell arguments, environment variables, commits and screenshots. It is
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

On macOS, Overview can report **Host facts unavailable** and collection
results of **unsupported**. The loopback services are running. Native OpenBSD
observations require an OpenBSD collector. The **Access** view needs the
separately attached PF observer.

If a sign-in form expires or another tab replaces it, choose **Open a new
sign-in form** and enter the token again. If a reload loses its connection,
the current view stays visible. Restore the connection and select **Reload
view** again.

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
AMD64, with public synthetic vectors and separate root probes. The guest must
produce two matching process-name sets after the boot build finishes, within
24 samples. The measured snapshots still compare every name. Manual browser
servers require a separate driver. Automated chart selection, session and
asset assertions remain mandatory.

The [OpenBSD traffic results](../../../conformance/docs/research/M1/traffic-openbsd-2026-12-13.md)
include the independent foreground Core, CLI and Console composition.
Service installation, appliance use and live gateway qualification remain open.
