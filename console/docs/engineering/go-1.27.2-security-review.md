# Go 1.27.2 patch reconciliation — 2026-10-18

Status: proposed under [Core #89](https://github.com/gonz0w/arxwall-core/issues/89).
This patch updates the selected compiler and standard-library patch level; it adds
no runtime module, product endpoint, privilege, service or deployment capability.

The [official release history](https://go.dev/doc/devel/release#go1.27.2) records
the October 8 security patch. Official vulnerability JSON identifies 1.27.2 as a
fixed stdlib version for each reviewed record:

| Advisory | Relevant family | Qualification boundary |
|---|---|---|
| [GO-2026-6603](https://vuln.go.dev/ID/GO-2026-6603.json) | HTTP/2 trailer memory | Source imports are not proof that this protocol is enabled. |
| [GO-2026-6604](https://vuln.go.dev/ID/GO-2026-6604.json) | Windows os.Root junction handling | Windows-only advisory; does not establish OpenBSD exposure. |
| [GO-2026-6607](https://vuln.go.dev/ID/GO-2026-6607.json) | TLS ECH parsing | TLS reachability depends on actual configuration and call paths. |
| [GO-2026-6611](https://vuln.go.dev/ID/GO-2026-6611.json) | HTTP/2 window-change CPU | Protocol/configuration and symbol analysis remain separate. |
| [GO-2026-6612](https://vuln.go.dev/ID/GO-2026-6612.json) | HTTP/2 flow-control refund | Protocol/configuration and symbol analysis remain separate. |
| [GO-2026-6613](https://vuln.go.dev/ID/GO-2026-6613.json) | HTTP CONNECT response desynchronization | Generic net/http import does not establish CONNECT exposure. |
| [GO-2026-6617](https://vuln.go.dev/ID/GO-2026-6617.json) | HTTP/2 HPACK race | Protocol/configuration and symbol analysis remain separate. |

Core/Console/Conformance import net/http; Console also renders html/template and
uses os.Root. Prefer the fixed supported patch rather than infer safety solely
from loopback binding, absence of an observed exploit or another project's scan.
This is not an exhaustive advisory inventory or a claim that all seven findings
are reachable in every Arxwall binary.

## Coupled inputs

Set .go-version, the go.mod minimum and all five archive pins to 1.27.2 in each
repository. Remove the now-redundant equal toolchain directive: Go 1.27.2 tidy
requires that normalization, and the existing readonly-module gate rejects it
otherwise. The module floor prevents a direct Go invocation
from silently using the older standard library; the existing wrapper still checks
the exact selected version and disables automatic toolchain switching.
All five SHA-256 values were compared with the [official download feed](https://go.dev/dl/?mode=json).
Other-platform metadata comparison does not verify downloaded bytes or native execution.
Go retains its BSD-3-Clause license; no third-party module graph is changed.

Conformance's current Core-forwarding verifier must require the patched native
compiler and reject a historical 1.27.1 report. Keep historical receipt files and
their named source/toolchains unchanged. A patch upgrade invalidates current
candidate acceptance evidence even when product source files are unchanged.

## Observed portable validation and remaining gates

The isolated candidate passed `make check lint test secrets` and all existing
`go-check`, `go-race` and bounded `go-fuzz` recipes on macOS ARM64. To share the
host safely, the Go recipes called the same pinned compiler directly with
`GOMAXPROCS=2` and `GOFLAGS="-mod=readonly -p=2"`; the repository wrapper otherwise
forces four processors. `GOTOOLCHAIN=local`, `GOENV=off`, `GOWORK=off`, private
build/module caches and disabled dependency downloads were retained. OpenBSD
AMD64 cross-builds passed; they are not native execution.

All 22 Python regression methods passed. Gitleaks reported no leaks under
the existing repository policy. The initial Core run of the prepared modules failed
the readonly gate because the equal minimum/toolchain directive was redundant. A non-mutating
`go mod tidy -diff` identified only that directive removal; after normalization,
the complete portable lane passed. No failed result was counted as qualification.

### One-off source vulnerability comparison

The existing Aervium `golang.org/x/vuln` v1.8.0 analyzer was reused without
installing a dependency or service. Its executable SHA-256 is
`ceee15f636183d3bd3be25e833c79d3fc828e84f7c7d35652e8ea177e379c9c5`;
its embedded build metadata identifies Go 1.27.2 and the pinned v1.8.0 module.
Each source scan used its actual selected compiler: original Go 1.27.1 against
an untouched exact-base source export, patched Go 1.27.2 against this candidate.
The analyzer's build compiler alone was not treated as evidence of target patch
level. Each scan had a 180-second deadline and two-processor/private-cache limits.

Target scope was `GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0`, source mode, symbol
analysis, `./...`, without test inclusion. Native CGo paths and actual deployment
configuration are outside this scan; no OpenBSD privilege/runtime claim follows.
The public Go database is a point-in-time input, not an enduring clean guarantee.
Scanner symbol findings are not independently confirmed exploitability: the
original Core/Console scans even report Windows-only GO-2026-6604 through shared
os.Root symbols while targeting OpenBSD. Its OSV platform condition remains
authoritative; those findings do not establish OpenBSD exposure.

| Candidate | Source input SHA-256 | Symbol-reported advisory IDs | JSON result SHA-256 |
|---|---|---|---|
| original | `e4c0b0facc019cfbc4efd08bfa56087ede3369b4688e9a586c717be19142251d` | GO-2026-6599, GO-2026-6600, GO-2026-6603, GO-2026-6604, GO-2026-6605, GO-2026-6607, GO-2026-6608, GO-2026-6610, GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617 | `50350c721ad9452e72783b0d8c05a1cfb0c56cccc0053f864212e22b860d99e0` |
| patched | `1bb56bd9e2dd58212f76bc8912e8b8225e20fb9d347ffece06f68a211b545232` | None reported in this scope | `d7911d5ee8d7a23cebf4cc3e5290e82d8d2f2e08bdb0823f2814158837fb2af5` |

Original source base: `cd1f6aadce6120f8bdb514ce34c1e79ee55ab663`. Source input hashes cover Go source,
module/sum files and .go-version; they do not authenticate the observer. The signed
PR head/tree bind the final delivered source. Raw local scan JSON and portable
logs are retained in the task audit evidence.

- original database/config: `[{"db":"https://vuln.go.dev","db_last_modified":"2026-10-08T22:31:09Z","go_version":"go1.27.1","protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"source","scanner_name":"govulncheck","scanner_version":"v1.8.0"}]`.
- patched database/config: `[{"db":"https://vuln.go.dev","db_last_modified":"2026-10-08T22:31:09Z","go_version":"go1.27.2","protocol_version":"v1.0.0","scan_level":"symbol","scan_mode":"source","scanner_name":"govulncheck","scanner_version":"v1.8.0"}]`.

Permanent scanner adoption and required CI enforcement remain a separate reviewed
suite quality-profile decision. No runtime module graph changed.

### Unexecuted qualification

Native status: **NOT_RUN** at the patched candidates. Paired local product
composition is also **NOT_RUN**; this source-only pass did not create product
bootstrap credentials or start a native fixture. Before merge, execute paired
local composition and affected OpenBSD Core/Console/Conformance qualification at
identified signed patched revisions, including privilege/runtime and independent
no-change/cleanup gates. Preserve failed/skipped attempts and original limits.
Historical receipts retain their named older candidates and compiler versions.
Core #43, Console #17, Conformance #18 and full M1 remain open. No BETA or complete
security qualification follows from passing portable checks or this scanner.
