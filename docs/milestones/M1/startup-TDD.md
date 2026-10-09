# Development startup and CLI Test Design

Status: Proposed implementation candidate. Date: 2026-10-08.
Related: [PRD](PRD.md), [EDD](EDD.md),
[ADR 0009](../../adr/0009-development-startup-cli.md),
[contract](../../contracts/management-v1.md).

| Requirement/test | Exercise | Expected result |
|---|---|---|
| M1-004 / AUTH-01 | Explicit init/re-init, unsafe token mode, argument diagnostics and client formatting | Exclusive private authority, no overwrite, secret/input redaction |
| M1-003 / PRIV-01 | Required native root startup test | Core rejects real/effective root before credential or bind |
| M1-004 / HTTP-01 | Loopback endpoint/authority, wrong schemes/hosts/zones, proxies, redirects and refresh | Literal validated destination/Host, no redirected authority, fixed POST marker |
| M1-005 / CONTRACT-01 | Max uint64 JSON, nulls, error exit, page selectors and restart | Original wire values, exact selected generation, explicit expiry/error without fallback |
| M1-007 / LIMIT-01 | Oversized/malformed/version/error responses, canceled context and shutdown | Bounded response, fixed failure, server/cache joined, listener released |
| M1-001 / NATIVE-01 | Compiled CGo Core + CLI as nobody, native ready sections, independent Go interface-name oracle and direct HTTP client | Actual OpenBSD 7.9 AMD64 inventory flows through scheduler/cache/API/CLI; no synthetic substitution |
| M1-008 / RESTART-01 | SIGTERM actual Core, rebind listener, restart with same private credential, read previous generation | Clean exit/port release, new context, previous generation returns generation_expired |
| M1-003 / NOCHANGE-01 | Existing disposable VM baseline/after comparison and disposal | Config/PF/forwarding/services/route topology unchanged, original image unchanged |
| M1-009 / BUILD-01 | Foundation, CGo/pure-Go/race/fuzz/cross builds and native suites | Passing scoped evidence with exact candidate/binaries/toolchain/kernel |

The executable probe is a first-party black-box regression program, not the
independent Conformance repository's acceptance gate. It prints only assertion
names. Native unit tests also exercise the newly shared credential reader/client
and command lifecycle; the root-only skip as nobody needs its separate probe.
No raw credentials or actual inventory enters public evidence. Existing native
inventory evidence covers detailed counter/route oracles; this increment verifies
their flow through runnable composition. Full startup sanitation/confinement,
PF composition, Console/browser, forwarding continuity and hardware performance
remain separate work.
