# Native management boundary qualification

Date: 2026-10-08. Scope: backend API component with synthetic observations and
an empty real cache, on disposable OpenBSD 7.9 AMD64. M1 remains in progress.

Candidate: `629bfa37a35b8e7686e0a7dd640e70ae1e9858bb`, clean signed/DCO source.
The [sanitized receipt](management-2026-10-08.json) records exact source/example
hashes, executable/build/kernel inputs, required probes and VM disposal. Related:
[contract](../../contracts/management-v1.md), [ADR 0008](../../adr/0008-management-boundary.md),
[Test Design](../../milestones/M1/management-TDD.md).

## Results

The separate root-refusal probe passed. All required unprivileged tests passed
as nobody, including real IPv4 and IPv6 loopback HTTP through the public server
constructor and a pending real cache. The root-specific test's skip in this suite
is expected and covered by the required separate probe. The native suite also
passed the published contract vectors and selector fuzz seeds.

Checks cover exact Host/backend-only request authority, wrong/duplicate/cookie
credentials, failure throttling without locking out valid clients, private token
creation/loading/replacement and unsafe type/mode/symlink/hard-link rejection,
generation/cursor semantics, missing/empty/stale/partial facts, precision above
2^53 and at max uint64, escaped names, pending/not_implemented responses, refresh
caps, concurrent requests, handler admission and connection close races, header
limits, cancellation and listener cleanup.

The Go 1.27.1 pure-Go cross-built executable ran on the actual guest kernel.
SHA-256: `e4e17208dd76fd52992d996a9afd3f6d5a7414536a81cee928748e51fe7908e5`.
Synthetic examples were transferred separately, verified by hash and made readable
to the test identity. Temporary credentials were generated inside the disposable
guest; no token was copied to the repository, response, or public receipt.

Local checks passed: repository/lint/secrets, 34 Python regressions, CGo/pure-Go
Go tests, host race tests, OpenBSD cross-builds and three bounded fuzz targets.
The source-digest field named credential.go triggered the scanner's generic key
heuristic. An exact path/line/digest exception covers that public SHA-256 only;
a subsequent Python regression verifies unrelated secret findings still fail.
The management selector target exercised 36,207 inputs in its bounded local run.
Race instrumentation and fuzz expansion ran on macOS ARM64, not the native guest.
Follow-up evidence documentation leaves qualified executable/example inputs unchanged.

## Isolation and comparisons

The pinned OpenBSD image ran under QEMU 11.1.1 TCG on an ARM64 host with four
virtual CPUs and 4096 MiB RAM. Guest external egress and host mounts were disabled;
only private loopback SSH bootstrap was exposed. Its public key was replaced and
verified rejected before baseline. The API's test listeners were guest loopback
only and closed during each test; no persistent product service was installed.

Configuration files, main PF rules, forwarding flags, enabled services and route
topology remained unchanged. SSH activity changed route counters only. The VM was
destroyed and the original image verified unchanged. An earlier candidate's
fixture timed out in the baseline snapshot before tests started; it established
no native pass. Qualification required the successful final-candidate rerun.

## Remaining qualification

These tests exercise synthetic observations and the real cache's pending read
path. They do not execute native collectors, compose the PF client, or establish
CGo inventory/cache/server integration. Browser login/sessions/CSRF, CLI/Console
consumers, independent black-box Conformance, product startup and descriptor/signal
hygiene, process confinement, dual-stack forwarding/restart tests, current-errata
release qualification and measured hardware performance remain open. The pinned
patch list is an input, not a claim of current errata coverage.
