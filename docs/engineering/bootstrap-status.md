# Development foundation status

Date: 2026-10-08. Product name: Arxwall. Phase: specification and repository
foundation review. The repository includes pinned development tools, Go module
and smoke build wiring, contributor guidance, CI configuration and independent
foundation regression tests. No firewall behavior is implemented or qualified.

GitHub CI runner registration is pending explicit maintainer authorization.
Automatic approval review rejected registration because self-hosted workflow
execution on the local Mac is a significant security-boundary change beyond
repository setup. No runner was registered or started by this work. Local validation passed: repository/link/config checks, ShellCheck/actionlint,
foundation regression tests, Gitleaks, Go formatting/vet/build checks and an
OpenBSD AMD64 cross-build of the smoke program. Core has 14 foundation tests;
Console and Conformance each have 11. These are development-tooling results,
not native firewall acceptance. CI jobs remain queued until an authorized runner is available.
No hosted fallback or simulated passing CI status is substituted.

The first product work is the disposable OpenBSD native observation spike defined
in Core's M1 packet. Native hardware qualification and production migration remain
separate gates. Current design and tooling changes are submitted through open PRs.
