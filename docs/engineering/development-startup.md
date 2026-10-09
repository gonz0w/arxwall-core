# Run Core and its CLI in development

Scope: explicit foreground development on a disposable system. This does not
install a firewall, change forwarding/configuration or enable a system service.
The initial native target is OpenBSD 7.9 AMD64 with CGo. macOS development and
pure-Go builds report unsupported inventory sections rather than synthetic facts.

Build with the pinned toolchain and run as an ordinary unprivileged identity:

```sh
make build
mkdir -m 700 "$PWD/.tools/development-state"
.tools/build/arxwall-core init --state-dir "$PWD/.tools/development-state"
.tools/build/arxwall-core serve --development \
  --state-dir "$PWD/.tools/development-state" --listen 127.0.0.1:8181
```

The state directory must be absolute, existing, owned by the process and mode
0700. `init` exclusively creates a canonical mode-0600 `management.token`. It
prints no secret and refuses existing files. `serve` refuses real/effective root,
unsafe credentials and non-loopback addresses. It prints its actual bound
address; port zero is available for disposable tests. Stop with SIGINT/SIGTERM.
Use a controlled shell without inherited descriptors/authority; complete service
startup/confinement has not been qualified.

From another shell, using the same identity and private credential directory:

```sh
.tools/build/arxwallctl --state-dir "$PWD/.tools/development-state" status
.tools/build/arxwallctl --state-dir "$PWD/.tools/development-state" current
.tools/build/arxwallctl --state-dir "$PWD/.tools/development-state" \
  --limit 1 interfaces
.tools/build/arxwallctl --state-dir "$PWD/.tools/development-state" refresh
```

All CLI options precede the operation. Operations are `status`, `current`,
`interfaces`, `counters`, `routes`, `pf` and `refresh`. Reads select the current
generation unless `--generation` supplies an exact ID. For lists, choose an
optional `--limit` (1–500) with that generation, or pass only `--cursor` from the
previous page. There is no automatic pagination or retry. Expired generations
return the API's 410 error; choose a new generation explicitly. PF remains an
explicit 501 `not_implemented` response.

Each invocation outputs the original version-1 JSON to stdout. API refusal also
outputs the JSON error and exits 1; fixed diagnostics go to stderr. Argument
syntax exits 2. Connection/credential/malformed-response failures exit 1 without
reflecting secrets or arbitrary arguments. Large integer strings and unknown
nulls stay unchanged. Refresh schedules/coalesces read collection only.

`--endpoint` changes the literal loopback IP:port. When an SSH tunnel exposes Core
at another local port, `--authority` supplies Core's exact original loopback
listener IP:port as Host. Credential provisioning to that client must remain
private and owner-only; there is no token argument, environment variable, login
prompt or automatic copying operation. Core is a backend endpoint; browser
sessions belong to the future Console.

To revoke a credential, stop Core and its clients, remove the private token file,
run `init` again and restart the clients. There is no hot rotation or implicit
replacement. Keep `.tools` ignored. Never commit tokens or use these builds on
the existing OPNsense gateway.

`make native-startup` builds and probes CGo composition on the existing pinned
disposable guest. Its independent executable probe imports no Core packages and
prints assertion names only. Native receipts must identify source/toolchain and
limited baseline comparisons; this gate does not establish full M1 acceptance.
