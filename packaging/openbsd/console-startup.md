# Run the installed Console on localhost

This guide starts the installed Core and Console in the foreground as one
ordinary unprivileged user on an isolated OpenBSD 8.0 amd64 lab guest. The
package installs the programs and this guide; it starts nothing. This explicit
`--development` profile serves read-only observation over local HTTP. It does
not provide firewall configuration, production HTTPS or guardian authority.
OpenBSD 8.0 native inventory support remains separate from package installation;
unsupported observations must remain visibly unavailable.

## Start Core

Use an ordinary login shell without inherited privileged descriptors. Do not
run these commands as root. Choose fresh, absolute state paths in your own home
and keep both terminals open. From that home directory:

```sh
umask 077
mkdir -m 700 "$HOME/arxwall-core-state"
/usr/local/sbin/arxwall-core init --state-dir "$HOME/arxwall-core-state"
/usr/local/sbin/arxwall-core serve --development \
  --state-dir "$HOME/arxwall-core-state" --listen 127.0.0.1:8181
```

Core prints its literal listener address. In another shell as the same user,
check the authenticated backend:

```sh
/usr/local/bin/arxwallctl --state-dir "$HOME/arxwall-core-state" status
```

A refused or unsupported observation is not a fresh zero. Do not attach PF or
other privileged readers as part of this guide.

## Start Console and sign in

In the second shell as the same ordinary user:

```sh
umask 077
mkdir -m 700 "$HOME/arxwall-console-state"
/usr/local/bin/arxwall-console init --state-dir "$HOME/arxwall-console-state"
/usr/local/bin/arxwall-console serve --development \
  --state-dir "$HOME/arxwall-console-state" \
  --core-state-dir "$HOME/arxwall-core-state" \
  --core-endpoint 127.0.0.1:8181 --listen 127.0.0.1:8191
```

Open `http://127.0.0.1:8191` on the guest's localhost. Read
`$HOME/arxwall-console-state/console.token` privately and enter it in the sign-in
password field. Do not put it in command arguments, environment variables,
logs or screenshots. This browser credential is distinct from Core's
`management.token`, which stays in the backend's private directory.

After sign-in, Overview shows the current observation and explicit gaps. Follow
System, Traffic and Access using normal links. Reload view updates the selected
workspace through the bundled HTMX asset when JavaScript is available; ordinary
links and full-page forms also work without JavaScript. Request collection only
queues read collection. Logout revokes the current session.

For a browser on another machine, use SSH forwarding only when the guest is
already authorized for that connection. Forward local port 8191 to guest
127.0.0.1:8191 and keep the browser URL exactly `http://127.0.0.1:8191`.
A different browser Host/Origin or port is refused; do not expose this HTTP
listener on a LAN or replace the literal address with a hostname.

## Stop and recover

Press Ctrl-C in Console and Core's terminals, or send SIGTERM to those exact
foreground processes. Console restart clears browser sessions and pre-login
signatures. Sessions also expire after twenty minutes idle or eight hours total.
No service is enabled at boot.

Both state directories must remain absolute, process-owned mode 0700. Their
credentials must be regular, single-link, owner-only mode 0600 files; symlinks,
unsafe state, root and non-loopback listeners are refused. `init` refuses an
existing credential. On startup refusal, inspect ownership and the selected
paths rather than weakening permissions or using root.

To replace the browser credential, stop Console, deliberately remove only its
`console.token`, rerun its `init` command and restart Console. To replace Core's
credential, stop Core and Console, deliberately remove only `management.token`,
rerun Core `init`, then restart both programs. Never remove commissioned policy
or guardian state for a Console problem. Package removal leaves these privately
created directories in the operator's custody.
