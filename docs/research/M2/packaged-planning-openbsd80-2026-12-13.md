# Packaged planning reader on OpenBSD 8.0 amd64

[Core #47](https://github.com/gonz0w/arxwall-core/issues/47) · CHANGE-01,
C-AUTHORITY and C-DRIFT · 2026-12-13

The [previous installed check](installed-planning-read-openbsd80-2026-12-13.md)
used a separate test executable. This check uses the installed Core binary
and [commissioned provisioning script](../../../packaging/openbsd/provision-planning.sh)
on disposable children of the [#63 installation](commissioned-console-openbsd80-2026-12-01.md).
The lab has no uplink, host forwarding or VNC.

## Inputs

| Input | Revision or SHA-256 |
| --- | --- |
| Implementation | [`d49956a`](https://github.com/gonz0w/arxwall-core/commit/d49956a4ca585b931734cd766f340178a96e3fe0) |
| Git archive | `f3cc4b693a945e99eae8913541cfab595a66d55c2ee28d9b31ea0de670005b6d` |
| Signed lab package | `c950f5c1fb8d6ed5e25f43a14c7e2c983594724f17e53d5106e88c03c6167351` |
| Core executable | `7e3cc5c8baafe5dfa676b1254771294e15a19b6e14bbd8a80a3dfcd9c90479f9` |

The disconnected builder verified the archive. The build account ran the
commissioned history check and `make commissioned-package` with the original
lab profile. The package name override `arxwall-core-0.0.0p1-commissioned`
allows replacement of the earlier lab version. It does not change the
repository version. The package was signed with the guest's lab-only key
and verified with `signify`. The build account passed the following tests
with native Go 1.27.3, cgo enabled and module downloads disabled.

```sh
go test -p=2 -vet=off -tags arxwall_commissioned -mod=readonly -trimpath -buildvcs=false -count=1 -run '^TestPlann' ./internal/management ./internal/commands
```

The harness and documentation in the follow-up commit are separate from
the signed archive. The package digest was checked after transfer.

## Installed package

The appliance verified the test media and package signature before
`pkg_add -r` from local read-only media. The lab checked `pkg_info`, the
installed Core digest and file modes, and required a silent, successful
`pkg_check -Inx`. Installation created neither credentials nor a listener.

The initial exercise followed the [operator guide](../../../packaging/openbsd/README.md#provision-the-planning-reader).
The role could not start before provisioning. The script refused the Core
account and extra arguments. The local root invocation succeeded once.
The lab checked ownership, mode, file type, link count and token length.
The service account could read both verifiers and neither client token.
Another provisioning attempt failed without changing any of the four files.

The executable refused root, a listener override, a group-writable
observation verifier and a verifier matching the planning bearer. Each
temporary verifier change was reversed on the disposable disk and all
four digests matched their original values before HTTP checks.

## Read and restart

Run the [packaged check](../../../tools/installed-planning/check-packaged.sh)
from trusted media on the isolated, provisioned appliance with port 8181
idle. The harness requires the local root console to change roles, read
the manifest and exercise the two private clients.

```sh
/bin/ksh /mnt/check-packaged.sh --isolated-guest
```

Each invocation runs two foreground cycles under `_arxcore`. The client
reads the expected principal from the protected profile. It uses bytes
88–119 of the selector to locate the manifest, then reads the epoch,
unsigned big-endian sequence and revision at offsets 72, 104 and 304.
The complete JSON body has to match, including the decimal sequence.
Every HTTP response must include `Cache-Control: no-store`.

| Request | Credential | Observed |
| --- | --- | --- |
| Policy authority | None | 401 |
| Policy authority | Observation | 403 |
| Status | Planning | 401 |
| Status | Observation | 200 |
| Policy authority | Planning | 200, exact manifest match |

Each cycle ended with SIGTERM, exit code zero and a closed listener.

## Cold boot and test limitations

Each cold boot used a new writable child of the shut-down installation.
The first attempt hit the host's 20-second media verification limit. The
guest returned success after that limit. A second attempt with a longer
wait stopped in the OpenBSD kernel at `wdc_free_xfer` after a virtual
ATAPI device error during media verification. Neither attempt reached
the reader exercise. The fault remains unresolved for that virtual
optical drive configuration.

The next boot omitted the virtual CD drive. The package was already
installed. The isolated serial link carried the harness and expected
Core digest into a private guest directory. The guest verified their
hashes, the installed executable and the package database again. No
product timeout, permission, credential or guardian check was relaxed.

This boot recovered the same sequence and revision with a different
epoch. Both client tokens and both verifiers matched the pre-shutdown
digests. The first read cycle passed. The second stopped at the startup
check before HTTP. The original harness grouped port, readiness, process
exit and role checks under one marker, so the exact cause is unknown.
The guest also reported an `em0` transmit setup error. The host was
heavily loaded. Neither observation establishes the cause.

The harness now distinguishes those stages and identifies which HTTP
exchange failed without printing credentials, responses or diagnostics.
A fresh serial-only child passed both cycles with no transmit setup error.
It retained both tokens and verifiers, recovered a fresh epoch with the
same confirmed sequence and revision, and started with the port closed.
The intermittent second-start failure did not recur. It remains unexplained.

The selector digest, active PF rules digest and watchdog values matched
before and after the successful install and cold-boot exercises, compared
within each boot. Both watchdog values were zero at the test boundaries.
The guests stopped and the original builder and appliance disk digests
were unchanged. The lab also emitted a kernel relink failure warning seen
in earlier #63 fixtures. No kernel or interface repairs were attempted.

This evidence covers a signed lab upgrade, explicit provisioning and
loopback reads. It does not qualify a fresh installation, automated
service startup, credential distribution or rotation, network forwarding,
a release package, sustained pressure or authenticated policy changes.
