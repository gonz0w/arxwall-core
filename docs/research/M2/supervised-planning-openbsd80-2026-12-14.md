# Supervised planning reads and local rotation on OpenBSD 8.0 amd64

[Core #47](https://github.com/gonz0w/arxwall-core/issues/47) · CHANGE-01,
C-AUTHORITY and C-DRIFT · 2026-12-14

This follows the [foreground test](packaged-planning-openbsd80-2026-12-13.md).
The lab used disconnected writable children of the [#63 builder and commissioned
installation](commissioned-console-openbsd80-2026-12-01.md). The appliance had
sealed interfaces, no host forwarding and no VNC.

## Artifact

| Input | Revision or SHA-256 |
| --- | --- |
| Implementation | [`cb65de6`](https://github.com/gonz0w/arxwall-core/commit/cb65de6a4383f27487927c2d8c5f44ae82925caa) |
| Git archive | `54e32b05e92dffddf7f74dde51c16cd90b05fb094ba6fda0468817fb93e249ca` |
| Signed package | `f7265f5b43bc3f2ead8c7948cc76bb86ee2a40e50e03957b55cb52f9fd033789` |
| Core executable | `c7fd224b9d6c8031b59e330258d7ff7506e0ddb6258ee0aeb3c11bd679475cb6` |

The first build at `5c43e19` was stopped before installation. Source review
identified that the staging directory would inherit the reader group.
The replacement explicitly sets the staging group to wheel and checks
the existing profile before generating credentials.

The builder verified the corrected archive. The build account passed the
commissioned history check and built with `make commissioned-package`
using the original lab profile. A lab-only name override selected
`arxwall-core-0.0.0p2-commissioned` for the upgrade. The builder signed the
package with the existing lab key and verified it with `signify`. The
transfer digest matched. The native tests passed under Go 1.27.3 with cgo
enabled and module downloads disabled.

```sh
go test -p=2 -vet=off -tags arxwall_commissioned -mod=readonly -trimpath -buildvcs=false -count=1 -run '^TestPlann' ./internal/management ./internal/commands
```

The [test harness](../../../tools/installed-planning/check-packaged.sh)
and updated operator guide are separate from the signed archive. Portable
[supervisor tests](../../../internal/commands/planning_supervision_test.go)
exercise the restart limit, delay sequence, stable-run reset and stop
during backoff or an active run. These tests use simulated time.

## Installed service

The disposable appliance verified the signature and upgraded from local
media with `pkg_add -r`. It checked `pkg_info`, the executable digest, file
modes and a silent successful `pkg_check -Inx`. Installation created no
profile, active rc.d script or listener. The root console provisioned the
client pair using the [package guide](../../../packaging/openbsd/README.md#provision-the-planning-reader).
The harness then installed and enabled the template on this guest only.

```sh
/bin/ksh /mnt/check-packaged.sh --isolated-service
```

| Exercise | Observed |
| --- | --- |
| First start | `rcctl` started one supervisor and a worker under `_arxcore`. The worker's parent PID matched the supervisor. |
| Concurrent use | Foreground startup and rotation were refused while the service was active. Both tokens and both verifiers remained unchanged. |
| Worker killed | Same supervisor, different worker PID, successful authenticated reads before and after. |
| Offline refusals | Unprivileged caller, extra argument, pre-existing barrier, incorrect token mode and incorrect token binding all failed. A barrier also blocked foreground startup. |
| Offline replacement | Both tokens changed. The principal stayed the same. Both files were single-link root:wheel 0600 with the expected length. |
| Restart | The old observation and planning tokens each returned 401 on their former endpoints. Both replacements succeeded. The service stopped cleanly and remained enabled for the cold boot. |

Each successful cycle checked an anonymous request (401), observation
credentials on the planning route (403), planning credentials on the
observation route (401) and both intended operations (200). The client
compared the complete policy response with the principal and the epoch,
sequence and revision from the independently selected manifest. Every
response required `Cache-Control: no-store`. The old pair was held only
in the guest's private temporary directory during the rejection test.

## Enabled cold boot

A new child of the shut-down installation booted without the virtual CD.
The boot log reported `starting package daemons: arxwall_planning.`
before login. The harness and expected executable digest were delivered
over the isolated serial link and verified inside the appliance. The
harness SHA-256 on both boots was
`518151fec80b675c376fba55b56b12b61d5cdb88dc3b045d2d4777014b2c835b`.

```sh
/bin/ksh /root/package47/media/check-packaged.sh --isolated-reboot
```

The service answered before any manual start. Both rotated tokens and
both verifier digests were unchanged. The epoch changed while the
confirmed sequence and revision stayed the same. Killing the supervisor
caused the worker to exit and the port to close. Explicit restart produced
another exact read. The lab stopped and disabled the service afterward.

Across five HTTP cycles, the selector and PF rule digests matched before
and after each boot's exercise. Both watchdog values were zero at each
boundary. The original builder and commissioned disk hashes matched
after shutdown. Both appliance boots logged the existing kernel relink
warning. Neither logged a transmit setup error or virtual ATAPI fault.

## Limits

This was a signed lab upgrade and a controlled cold boot. No fresh install,
hardware qualification, network forwarding, power interruption during
rotation, external client delivery or sustained load test was performed.
The earlier intermittent startup failure is still unexplained. The
service has bounded retries and no guarantee of availability after its
budget is exhausted. The [authority contract](../../contracts/planning-authority-v1.md)
remains read-only. No plan, apply, confirmation or rollback was requested.
