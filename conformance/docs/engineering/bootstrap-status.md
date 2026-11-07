# Development foundation status

Date: 2026-10-08. Product name: Arxwall. Phase: specification and repository
foundation review. The repository includes pinned development tools, Go module
and smoke build wiring, contributor guidance, CI configuration and independent
foundation regression tests. No firewall behavior is implemented or qualified.

The maintainer explicitly authorized local runner registration and execution on
2026-10-08. Three private repository runners were registered and started on the
local Mac using Core's `tools/local-runner.py`. They are ordinary processes; no
system service or login item was installed. Checks queue while the Mac is offline
or the listeners are stopped. After a restart, start them manually with the
commands in the development guide.

The initial [GitHub foundation run](https://github.com/gonz0w/arxwall-conformance/actions/runs/37823094099)
passed `repo-hygiene`, `pr-title` and `dco` for revision
`9c6f327c91c70debf95d3f5452fe410b9409c8bc`. Later revisions have their own check results in
[the review PR](https://github.com/gonz0w/arxwall-conformance/pull/1).
Local and CI validation cover repository/link/config checks, ShellCheck/actionlint,
foundation regression tests, Gitleaks, Go formatting/vet/build checks and an
OpenBSD AMD64 cross-build of the smoke program. Core has 14 foundation tests;
Console and Conformance each have 11. These are development-tooling results,
not native firewall acceptance. There is no hosted fallback or simulated passing
CI status. Public contributor CI still requires isolated execution as described
in the development guide.

The first product work is the disposable OpenBSD native observation spike defined
in Core's M1 packet. Native hardware qualification and production migration remain
separate gates. Current design and tooling changes are submitted through open PRs.
