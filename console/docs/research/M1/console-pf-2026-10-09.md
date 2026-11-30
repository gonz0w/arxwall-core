# Native Console PF contract and HTML components

Date: 2026-10-09. M1 remains in progress.

Console candidate: `c8c9ff51bf8520646f46601739ab997cba892f35`.
Paired Core candidate: `68b8826ca66ed1848580a50fb6ae8681dd4bfc28`.
Both were clean signed/DCO candidates before qualification. The
[sanitized receipt](console-pf-2026-10-09.json) records selected source,
asset/vector/provenance, executable, build profile, kernel and VM inputs.
Related: [ADR 0002](../../adr/0002-pf-observation-views.md),
[Test Design](../../milestones/M1-TDD.md).

## Native results

All eight mandatory groups passed on the actual OpenBSD 7.9 AMD64 kernel:
separate Core/Console/command root refusal, unprivileged Core management, backend,
private-file, Console and command suites. 40 top-level tests passed;
identity-specific skips have their separate opposite-identity probes. Cross-built
Go 1.27.1 pure-Go executables were executed natively; this is not a native CGo
Console build claim. No raw diagnostics, temporary credentials or inventory are
included in the public receipt.

The independent backend consumes published synthetic PF v1 vectors, preserving
false/zero, maximum uint64 strings, stale readings and null first-failure facts.
Malformed enabled/count types, noncanonical/overflow counts, fact absence and
contradictory metadata are refused. Optional summary omission remains valid.
Generation mismatch and PF pagination are refused; unknown additive statuses
remain uncertain. Fixed-envelope PF fact/type/status fuzzing is a separate host
check rather than native fuzz expansion.

Console tests run the actual backend HTTP client through authenticated HTML
rendering for Overview, System and Access. Summary/detail data and selected
links preserve the generation. Stale facts retain separate successful-fact and
latest-attempt times; missing observations never become Disabled/0. Expired
selection produces 410 with one backend read and no fallback. Invalid pagination
never reaches Core. Unknown status markup is escaped with an uncertainty notice,
and an unconfigured PF instance retains its explicit gap. These are synthetic
API responses, not native PF facts.

Existing real IPv4/IPv6 constructors, HTTP cookie login/navigation/logout,
session/resource/security boundaries, private-file checks and compiled Console
init/start/login-page/SIGTERM lifecycle also passed. Core's public PF contract
and credential suites ran separately in this guest. This does not rerun Core's
privileged PF client/helper composition or claim live native PF-to-browser flow.

## Host and browser results

Foundation/lint/secret checks, fourteen Python regressions, CGo/pure-Go tests,
host race checks and OpenBSD cross-builds passed. Bounded selector fuzzing passed
348,308 inputs; PF fact/type/status fuzzing passed 332,739 inputs. Existing
independent portable Core/Console composition passed all eight checks against
binaries built at this source pair, with PF unconfigured.

The Codex in-app browser inspected visibly labelled public synthetic layouts
exported from the tested templates with all forms/CSRF authority removed.
Overview's PF health row/detail link and Access's ready disabled/zero, maximum
count, stale and missing layouts were reviewed. At the 390-by-844 viewport,
maximum state count remained legible, and the measured page width was 390 pixels.
Keyboard Tab reached the skip link and Return focused the workspace. Desktop
review used the default 1280-by-720 viewport. The temporary viewport override,
preview tab and loopback preview server were cleaned up.

This browser inspection verifies layouts and keyboard entry only. It does not
exercise forms or pretend synthetic observations are native. Actual browser
cookie/form coverage is the existing HTTP component and independent portable
suite above. Cross-browser, screen-reader, full light/dark/reduced-motion and
accessibility acceptance remain open.

## Isolation and limits

The pinned QEMU 11.1.1 TCG guest emulated four AMD64 CPUs with 4096 MiB on ARM64,
without host mounts or external egress. The public bootstrap key was replaced
and verified unusable before baseline. Configuration files, PF rules, forwarding
flags, enabled services and route topology remained unchanged; route activity
counters may differ. VM teardown and unchanged base-image verification passed.
All selected source hashes were checked after the run. No persistent product
service was installed and no lab appliance was touched.

PF rule counters, counter history/charts, HTMX, packaged service confinement,
actual native PF-to-browser composition, independent forwarding continuity,
hardware budgets and full M1 acceptance remain separate work. Enabled PF is a
recorded aggregate fact, not evidence of effective access or safe exposure. The
pinned guest patch list does not establish current errata/release readiness.
