# Development foundation status

Date: 2026-10-08. Product name: Arxwall. Phase: M1 native component development.
The repository includes pinned development tools, Go module
and smoke build wiring, contributor guidance, CI configuration and independent
foundation regression tests. No firewall behavior is implemented or qualified.

The maintainer explicitly authorized local runner registration and execution on
2026-10-08. Three private repository runners were registered and started on the
local Mac using Core's `tools/local-runner.py`. They are ordinary processes; no
system service or login item was installed. Checks queue while the Mac is offline
or the listeners are stopped. After a restart, start them manually with the
commands in the development guide.

The initial [GitHub foundation run](https://github.com/gonz0w/arxwall-core/actions/runs/37823030980)
passed `repo-hygiene`, `pr-title` and `dco` for revision
`f0d5cca70326d5b2bc53b7e1187082041605198c`. Later revisions have their own check results in
[the review PR](https://github.com/gonz0w/arxwall-core/pull/1).
Local and CI validation cover repository/link/config checks, ShellCheck/actionlint,
foundation regression tests, Gitleaks, Go formatting/vet/build checks and an
OpenBSD AMD64 cross-build of the smoke program. The initial foundation had 14 Core tests;
Console and Conformance each have 11. These are development-tooling results,
not native firewall acceptance. There is no hosted fallback or simulated passing
CI status. Public contributor CI still requires isolated execution as described
in the development guide.

The first product work is the disposable OpenBSD native observation spike defined
in Core's M1 packet. Native hardware qualification and production migration remain
separate gates. Current design and tooling changes are submitted through open PRs.

The [initial M1 native research](../research/M1/native-observation-2026-10-08.md)
runs actual OpenBSD observations and boundary probes in an isolated disposable
VM. That checkpoint had 23 Python regression tests and seven Go research tests, including
host race checks. The tested research candidate, native findings and remaining
qualification gates are separate from product/M1 acceptance.

The [native libc binding checkpoint](../research/M1/native-bindings-2026-10-08.md)
adds kernel caller identity and in-process pledge/unveil component evidence.
Core has 27 Python tests, nine portable Go tests and separate native subprocess
cases. The bounded helper, authenticated management contract and Console remain
to be implemented; M1 is in progress.

The [PF-only helper checkpoint](../research/M1/pf-helper-2026-10-08.md) adds the
first bounded native observation operation, with a separate worker UID, strict
local protocol, descriptor cleanup/deadlines and kernel read-only enforcement
evidence. Core now has 29 Python regressions and bounded Go protocol fuzzing in CI.
Public management, remaining collectors, Console and full M1 acceptance stay open.

The [unprivileged inventory checkpoint](../research/M1/inventory-2026-10-08.md)
adds selected OS/interface/address/counter and table-zero route reads with
independent native oracles and process-group ownership regressions. Core has
31 Python regressions, portable CGo/pure-Go tests, host race tests and bounded
protocol/inventory parser fuzzing in CI. Native component evidence names the
exact source and binary/header/kernel inputs; cache, authenticated management,
remaining capabilities and complete M1 acceptance remain open.

The [cache checkpoint](../research/M1/cache-2026-10-08.md) adds a single inventory
scheduler, eight immutable generations, independent attempt/fact timestamps and
explicit stale/missing/expired states. All synthetic lifecycle tests passed as
nobody on the disposable 7.9 AMD64 guest. CI now has 33 Python regressions plus
CGo/pure-Go/race/fuzz and the cache cross-build. Native collector/PF composition,
public contracts, authentication, counter history and full M1 acceptance remain open.

The [management checkpoint](../research/M1/management-2026-10-08.md) adds the
[v1 backend contract](../contracts/management-v1.md), private bearer bootstrap,
exact loopback authority, bounded page/refresh/authentication semantics and explicit
missing/stale/expired results. Real IPv4/IPv6 loopback HTTP, private credential
files and root refusal passed on the disposable native guest. Core now has 35
Python regressions and three fuzz targets. Browser sessions, CLI/Console consumers,
independent Conformance, native composition/startup and complete M1 acceptance remain open.

The [development startup checkpoint](../research/M1/startup-2026-10-08.md) adds
explicit unprivileged foreground Core and an authenticated JSON CLI. Pinned native
CGo binaries passed actual inventory/cache/API/CLI flow, direct HTTP authentication,
interface-name oracle, SIGTERM cleanup and restart expiry on disposable OpenBSD.
The new command/client suites and separate root startup refusal also passed.
Core has 37 Python regressions and required cross-builds for both commands.
Full appliance startup/confinement, PF composition, Console browser protection,
independent Conformance and full M1 acceptance remain open.
