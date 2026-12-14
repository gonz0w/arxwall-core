# Installed guardian read on OpenBSD 8.0 amd64

[Core #47](https://github.com/gonz0w/arxwall-core/issues/47) · CHANGE-01,
C-DRIFT and C-AUTHORITY · 2026-12-13

This check compares the [backend response](../../contracts/planning-authority-v1.md)
to the selected policy on a disposable child of the
[commissioned #63 installation](commissioned-console-openbsd80-2026-12-01.md).
The guest kept the previously installed guardian. The new Go reader ran
from separate test media under the installed `_arxcore` account. The
appliance had no uplink, host forwarding or VNC.

## Inputs

| Input | Revision or SHA-256 |
| --- | --- |
| Reader and tests | [`2c16d1d`](https://github.com/gonz0w/arxwall-core/commit/2c16d1d063b6e1f603e8b13fd29d1bc5ca82c1bd) |
| Source archive | `5323a8323995869ae6489ece8b42e23b4b075d2e1fef7f31c0edec5c532b22c1` |
| Installed test executable | `e0717e887202ce9e296439fee02283d8512dfe2d817d463ab8bd96030f8c0a2a` |

The isolated builder verified the archive of `go.mod`, `internal`,
`docs/contracts` and `tools/installed-planning`. It ran Go 1.27.3 with
cgo enabled, local toolchain selection and module downloads disabled.
The repository toolchain pin is unchanged.

```sh
go test -c -p=2 -vet=off -mod=readonly -trimpath -buildvcs=false -o management.test ./internal/management
./management.test -test.v -test.run '^TestPlann' -test.timeout=60s
go test -c -p=2 -vet=off -mod=readonly -trimpath -buildvcs=false -tags arxwall_installed_lab -ldflags='-s -w' -o installed.test ./tools/installed-planning
```

The unprivileged builder passed the management cases, including refusal of
a non-root socket peer and cancellation while a socket pair withheld its
reply. The startup refusal checks ran separately under root. Neither
socket-pair case counts as an installed guardian read.

## Independent comparison

The guest verified the executable digest before running the
[installed test](../../../tools/installed-planning/authority_openbsd_test.go).
The lab created one temporary verifier and principal in a previously absent
profile directory. The test used a separate observation credential. Neither
credential left the guest.

The test input is exactly 136 bytes delivered through standard input inside
the guest. The first 64 bytes are a random 32-byte bearer seed and a
random 32-byte principal. The lab used the generation selected by bytes
88–119 of `current.record` to read the remaining bytes directly from its
manifest. It copied the 32-byte epoch at offset 72, the eight-byte sequence
at offset 104 and the 32-byte revision at offset 304. All offsets start at
zero. The HTTP client independently renders the sequence as unsigned
decimal text and compares the complete JSON document. It never obtains
its expected values from the guardian socket.

## Results

The first run at [`87c4980`](https://github.com/gonz0w/arxwall-core/commit/87c4980c249910d86a9d5013674f111c090e514e)
passed the profile refusal cases, then stopped before HTTP at observation
credential creation. The temporary directory inherited the role's umask.
The test now sets mode 0700 explicitly, matching the existing credential
contract. Production checks stayed unchanged. The second run used a fresh
child of the same commissioned disk.

| Check | Observed on the corrected run |
| --- | --- |
| Profile and role | Refused absent and group-writable profiles under `_arxcore`. Refused root and nobody with the protected profile present. |
| Observation credential | Temporary directory initially 0755. Credential creation succeeded after the fixture secured it to 0700. |
| Backend isolation | Missing credential returned 401. Observation bearer on the planning route returned 403. Planning bearer on the observation route returned 401. Query string returned 400. |
| First read | HTTP 200 with the exact principal and independently selected epoch, sequence and revision. |
| Eight concurrent reads | One exact HTTP 200 and seven fixed HTTP 503 `policy_authority_unavailable` responses without policy data. The split depends on scheduling. |
| Subsequent read and shutdown | Exact HTTP 200 again. Server and observation cache exited on cancellation. The same loopback port could be bound again. |
| Appliance state | Identical SHA-256 digests of `current.record` and `pfctl -sr` output before and after the test. Watchdog period and automatic setting remained zero. |

Both test guests shut down. The builder and original commissioned disk
hashes matched their pre-run values. No policy change was submitted.

## Limits

This qualifies the opt-in reader against one previously installed guardian.
The executable shipped on that image was unchanged. Package provisioning,
production startup and rotation, resource exhaustion, drift at plan submission,
authenticated review, apply and fresh confirmation remain separate. The
burst checks safe responses under contention and does not establish a
throughput target or hardware qualification.
