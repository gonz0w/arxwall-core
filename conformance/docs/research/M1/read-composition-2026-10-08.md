# Independent native read composition

Date: 2026-10-08. M1 remains in progress.

Clean signed/DCO candidates selected before building:

| Repository | Candidate |
|---|---|
| Core | `5a001b2d6a9cbacd1a16cb0db9073ff306174fc3` |
| Console | `9a420ca4173ded69bbb2b28e14a976505880a591` |
| Conformance | `3ef798dda4212e0057a5cad97c8a03c441425e81` |

The [sanitized receipt](read-composition-2026-10-08.json) retains exact selected
source, native executable, kernel/header, toolchain and VM hashes. Every selected
source/asset/vector/driver hash matched after qualification. This evidence update
changes documentation only. SHA-first file records contain no credentials,
inventory, observation generations, private host paths or raw native diagnostics.

All nine mandatory checks in the [test design](../../testing/M1-read-composition.md)
passed on the actual OpenBSD 7.9 AMD64 kernel. The checker refused root separately
and completed its composition as nobody. Core and CLI used pinned Go 1.27.1 with
native CGo; Console and the independent checker used checksum-verified pure-Go
cross-builds executed in the guest. The reused fixture also built component test
executables, but this run executes the independent checker rather than claiming
those component suites ran again.

The checker initialized separate private credentials, started the actual Core
and Console executables, and independently decoded the public API. Every paged
interface, counter and route row matched the CLI at one selected generation.
Independent native OS release and interface names/indices matched the reported
facts; all native read sections were ready. Counters retained decimal strings.

HTTP forms completed login, selected-generation navigation, explicit refresh and
logout. The first selected interface/counter/route HTML rows matched the API.
Backend and Console credentials were not interchangeable; hostile authority,
Origin, duplicate authorization and invalid CSRF were denied. Resource requests
between loading login and posting it preserved the challenge. Cookie attributes
were checked and owned secrets were refused in response bodies.

Console restart invalidated its old session. Core outage returned the explicit
502 connection error; restart expired the old generation with 410 in both API
and HTML. Selecting the new generation recovered the page. Both owned services
stopped cleanly and released their listeners. PF remained explicitly unavailable
with 501; no helper was started.

The four-CPU, 4096 MiB QEMU 11.1.1 TCG guest ran on an ARM64 host, without host
mounts or external egress. The public bootstrap SSH key was rotated and verified
rejected before baseline. Configuration files, PF rules, forwarding flags and
enabled services were byte-for-byte unchanged. Route topology stayed unchanged;
SSH activity changed route counters. Guest teardown and unchanged base-image
verification passed. No persistent product service or live lab change occurred.

Local gates passed foundation/lint/secrets, fourteen Python regressions, normal
and pure-Go tests, host race tests, OpenBSD cross-builds and 134,119 bounded decoder
fuzz executions. Portable composition passed its eight checks, honestly omitting
the native-facts identifier. A separate deliberately incompatible CLI was refused
at public-pages-and-cli with no success report. The checker dependency closure
contained only its own packages and the Go standard library. Host tests and fuzz
expansion are separate from native evidence.

This establishes the scoped inventory-to-API/CLI/HTML development composition.
It does not close full M1 acceptance: independent route/counter/PF accuracy,
privileged helper integration, native stale/missing failure cases, forwarding
continuity with IPv4/IPv6 peers, resource/performance budgets, history/charts and
the complete real-browser/accessibility matrix remain open. HTTP cookie/form
checks do not prove browser SameSite enforcement. The pinned patch list records
fixture input, not current errata or hardware release readiness.
