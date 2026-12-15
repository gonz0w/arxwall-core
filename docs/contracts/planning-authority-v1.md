# Reading the confirmed policy before planning

[Core #47](https://github.com/gonz0w/arxwall-core/issues/47) adds an opt-in
backend read for M2 CHANGE-01. It answers one question. Which policy revision
has the guardian confirmed in this boot context, and at what sequence?
A client needs all three values to detect a change between review and
submission. The [plan contract](change-plans-v1.md) still requires a fresh
comparison by the owner at submission. Reading the values grants no permission
to prepare, apply or confirm a change.

## Availability and identity

The ordinary executable, development mode and `NewServer` leave this operation
unavailable. Only the commissioned build selects `arxwall_commissioned`.
Its argument-free `serve-planning` subcommand runs as `_arxcore`. It refuses
root, loads both protected verifiers and requires a successful guardian read
before binding `127.0.0.1:8181`. Startup never substitutes observation data
for missing authority. Each subsequent request performs its own read.
See the [commissioned package guide](../../packaging/openbsd/README.md#provision-the-planning-reader).
On OpenBSD 8.0 amd64 with cgo, an integrating caller can use `ListenPlanning`
with a literal loopback address, the observation cache and its credential.
This entry point loads and closes the protected profile and checks credential
separation before opening the socket. It rechecks identity at composition and
closes the listener on failure. Success returns the shared server and its
actual bound address. The caller must run the cache and `Server.Serve` with
a common cancellation context, cancel both on failure and wait for both
owners to exit. Even a cancelled startup must enter `Serve` to release the
listener. No additional port, service or configuration switch is required.

Core checks the dedicated unprivileged `_arxcore` account, group, current
identity and separation from the compiler and verifier accounts. Only
`/etc/arxwall/core/planning-principal.json` supplies the read identity.
Its ancestors through `/etc/arxwall` require root:wheel mode 0755, the
`core` directory root:_arxcore mode 0750 and the regular single-link file
root:_arxcore mode 0640. Core checks the named and open objects across the
bounded read. Replacement, symlinks, special permission bits and failed
closes prevent loading.

The file contains one JSON object of at most 4096 bytes. It has exactly
three fields, without escapes, duplicate keys or trailing values.

| Field | Required value |
|---|---|
| `version` | Integer 1 |
| `principal` | Nonzero 32-byte identifier in 64 lowercase hexadecimal characters |
| `verifier` | `sha256:` plus the nonzero lowercase hex digest of the canonical 43-character unpadded base64url bearer text |

The planner and observation verifiers must differ. Each bearer authenticates
only its own operations. The commissioned reader loads `observation.sha256`
from the same protected directory and applies the same file checks.
This file contains only 64
lowercase hexadecimal characters and a final LF. Its digest covers the
canonical observation bearer text without the LF. The distinct formats
prevent swapping the two files. Both verifiers are held for the process
lifetime. A separate explicit operator step provisions credentials once.
There is no automatic reload or rotation.

## Supervision and offline rotation

The commissioned [service template](../../packaging/openbsd/arxwall_planning.rc)
is inert until explicitly installed and enabled. The supervisor runs a
single fixed worker under the existing service identity, with no shell,
caller-selected executable, arguments or listener. It reaps each worker
before replacement, limits consecutive short runs to four and propagates
stop. A private pipe makes loss of the supervisor observable by the worker.
No monitor can acknowledge a policy change, alter PF or feed the watchdog.

Foreground and supervised starts take a nonblocking exclusive
[lock](https://man.openbsd.org/flock.2) on the protected principal file.
The worker inherits the same open description. Each start checks the
locked inode against the named file after checking for a rotation barrier.
The supervisor keeps its descriptor during backoff. This coordinates
the packaged commands on this revision. Stop earlier binaries and
independent integrations separately before upgrading.

The root-only [rotation procedure](../../packaging/openbsd/README.md#rotate-local-credentials)
exclusively creates `.rotation` before probing the lock. The probe uses
base Perl's flock operation. New starts refuse the barrier. The rotator
checks both tokens against their verifiers, preserves the principal and
generates a distinct pair under a private staging directory. OpenBSD
[inherits the parent group](https://man.openbsd.org/mkdir.2), so the
staging directory belongs to wheel. Replacement closes group access to
the profile until both clients and both verifiers have been replaced.
Failure after staging leaves admission blocked. Publication is a series
of renames behind an access gate. This does not establish power-loss
atomicity, secure erasure or a recovery procedure for live deployments.

## Backend exchange

Send `GET /api/v1/policy-authority` on the existing loopback server with one
`Authorization: Bearer …` header. The handler rejects query strings, request
bodies, transfer encodings and escaped path aliases. Existing Host, browser
header, timeout, failure throttling, 64-connection and 32-handler limits apply.
All responses are no-store JSON.

A successful response contains only `version` (1), `principal` (the configured
identifier) and `authority`. This last object contains `epoch` (64 lowercase
hex characters), `sequence` (an unsigned decimal string from `"0"` through
`"18446744073709551615"`) and `confirmed_revision` (`sha256:` plus 64 lowercase
hex characters). A candidate revision and an observation generation cannot
supply these values.

Missing or invalid authentication returns 401. Observation credentials and
disallowed request origins return 403. An authenticated unsupported method
returns 405 and invalid framing returns 400. Capacity or throttling can return
429. A failed read returns 503 `policy_authority_unavailable` without any
authority values, paths or native diagnostics. Never substitute cached data.

## Guardian exchange

The [native reader](../../internal/management/planning_openbsd.go) checks the
fixed socket at `/var/run/arxwall-guardian/intent.sock`, the root:wheel peer
and socket identity around the exchange. A planner and its copies share one
in-flight operation. The deadline is at most four seconds. Cancellation closes
the connection. An uncertain close disables that reader. There is no retry.

The [guardian](../../native/guardian/run.c) receives exactly 160 bytes with
`ARXGI02` plus LF, operation 3 and zero remainder, followed by a write
half-close. The reader requires one 256-byte `ARXGS02` plus LF frame and EOF
without control data. Only success in IDLE or READY is accepted. IDLE has no
candidate. READY must carry a complete candidate binding with the same epoch
and sequence and a five-minute monotonic interval. The guardian owns freshness.
The reader takes only the confirmed fields at byte offsets 176, 208 and 216,
checks reserved bytes and rejects zero epoch or revision.

## OpenBSD 8.0 component check

On 2026-12-13 a disposable amd64 guest with no NIC compiled the management
tests from [`e603eb7`](https://github.com/gonz0w/arxwall-core/commit/e603eb71989c7454127cf25f6a13e1401211516b).
The guest verified the SHA-256 of the read-only `git archive` input
(`go.mod`, `internal`, `docs/contracts`) before extracting it.
The digest was `13d84bfba0557a22754d83170392de9012bd15d90c56766292b45d0a4c18a100`.
The unprivileged build used the guest's Go 1.27.3, cgo enabled, with network
module access disabled. This is component evidence only. It does not change
the repository toolchain pin.

```sh
go test -c -o management.test -p=2 -vet=off -mod=readonly -trimpath -buildvcs=false ./internal/management
./management.test -test.v -test.run '^TestPlann' -test.timeout=60s
```

All eight top-level tests passed. The socket test accepted a split reply
and refused a short reply, a trailing byte and a passed descriptor. The
empty-planner constructor check ran. The root/nobody branch was outside
the build user's run. The guest shut down and the builder image hash was
unchanged.

## Qualification boundary

[Portable tests](../../internal/management/planning_test.go) cover the profile,
HTTP refusals and confirmed fields. [OpenBSD tests](../../internal/management/planning_openbsd_test.go)
use local socket pairs to check framing, peer refusal and cancellation.
The separate [installed read check](../research/M2/installed-planning-read-openbsd80-2026-12-13.md)
matched the selected manifest through the real guardian and loopback HTTP
server on a disposable commissioned guest. The [packaged check](../research/M2/packaged-planning-openbsd80-2026-12-13.md)
exercises local credential provisioning and foreground restart with the
installed executable. The [supervised service check](../research/M2/supervised-planning-openbsd80-2026-12-14.md)
covers worker loss, offline rotation and automatic startup after recovery.
External client distribution, sustained pressure and stale-plan refusal
through the authenticated workflow remain open.
