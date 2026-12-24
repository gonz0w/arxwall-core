# Run Core and its CLI in development

For [offline firewall rule editing](firewall-drafts.md), build only
`arxwallctl` and use `draft --help`. You can skip service startup,
state initialization and credentials for that workflow.

The [paired Go 1.27.2 qualification packet](paired-go1272-qualification.md)
separates exact-candidate portable composition/browser work from the fresh native
execution packet. Existing native receipts do not qualify a changed compiler.

The [history read contract](../contracts/history-v1.md) adds
`arxwallctl --state-dir ABS --interface em0 [--generation ID] history`.
It reads bounded cached samples with exact decimal counters/deltas and explicit
null gaps. Omit generation for current; limit/cursor are refused. It does not
execute a native collector or change the firewall.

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
return the API's 410 error; choose a new generation explicitly. Without an attached
helper, PF preserves the explicit 501 `not_implemented` response.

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

## Optional aggregate PF observation

On disposable CGo OpenBSD 7.9 AMD64, an operator-owned instance of the reviewed
PF read helper can be attached through `serve --development --pf-helper-socket ABS`.
Core stays unprivileged and does not launch, replace, unlink or supervise the helper.
Its socket must be root-owned 0660 in Core's primary group, inside a root-owned
0710 parent with safe root-owned ancestors. Symlinks and unsafe ownership are
refused. An explicitly empty flag and unsupported native profile fail startup.

Only enabled status and aggregate state count are collected through the shared
cache. CLI `pf` and the configured summary expose exact generation/status and
separate attempt/fact timestamps. A stopped helper produces explicit missing or
stale failure, never inferred disabled/zero data. Restarting the operator-owned
helper permits a later collection to recover without restarting Core. Rule/state
contents, counters and writes are unavailable.

`make native-pf` builds the existing controlled test-helper launcher and an
independent API/CLI composition probe in the pinned VM. It checks stable pfctl
facts, actual seqpacket client authority/FD rejection, helper outage/recovery,
cleanup and limited no-change snapshots. This supplies a test entry, not a
packaged privileged executable, service installer or live-appliance instructions.
See [ADR 0010](../adr/0010-pf-cache-management.md) and its
[test design](../milestones/M1/pf-composition-TDD.md).

## Fixed PF rule observations

On the scoped OpenBSD 7.9 AMD64 CGo profile, real/effective UID/GID65534 can
explicitly select `serve --development --pf-rules`. This reads the operator-started
ADR 0019 foreground listener at `/var/run/arxwall-rule-read/read.sock`. There is
no runtime socket override, automatic listener startup or interlock repair.
Aggregate `--pf-helper-socket` is independently optional. Account/service setup
is not supplied by this development increment.

Use `arxwallctl --state-dir ABS [--generation ID] [--limit N] pf-rules` for one
cached public page, or use its returned cursor. Follow the
[rule observations contract](../contracts/pf-rules-v1.md) for scope, decimal
counter precision and missing/stale semantics. Configured capability does not
mean listener health. Reconciliation remains explicit operator authority.
The `arxrulefixture` build tag selects a literal disposable `/home` socket only;
it must not be used for product builds.
