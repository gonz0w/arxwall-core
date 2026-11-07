# Independent named service-check consumer evidence

Date: 2026-10-15. Status: Scoped component qualification; full M1 remains open.
Related: [grouped Test Design](../../testing/M1-named-service-consumers.md),
[sanitized receipt](named-consumer-conformance-2026-10-15.json) and
[Conformance #93](https://github.com/gonz0w/arxwall-conformance/issues/93).

## Exact candidates and independence

Executed signed/DCO Conformance `df462b07dc7137a2435cbf325799a3618edf6b54` pairs with Core
`211d224c74da5a59ee69a24d17b23df0f2eda845` and Console
`43e67107c42b0f3441bd2c1b5272506bb2ef1199`. All three trees were clean at build
selection. Every one of 297 selected inputs matches the executed candidate's
Git blob and current file; the harness rechecks the selected source closure after
execution. The later evidence-only commit changes no qualified Go source,
fixture, toolchain pin, native harness or selected harness regression. The
Conformance SSH signature verifies against the maintainer key; the two upstream
merge identities are recorded separately from local signature verification.

The checker imports no product package/DTO. Its own map decoder and HTML oracle
require exact descriptor/scope/count/result consistency and original interval
associations. Every published success/missing/stale vector is checked by independent
semantics; malformed count, descriptor, result, interval and freshness controls
are refused. The CLI is checked for byte fidelity and exits separately from
qualification of the report's semantic content.

## Executed consumer scope

All 165 mandatory independent Test/Fuzz seed groups, the new controller's
root refusal and all eight grouped consumer stages pass. Cross-built pure-Go
Core/CLI/Console/checker/component binaries execute on OpenBSD 7.9 AMD64 in the
pinned QEMU 11.1.1 TCG guest (four CPUs, 4096 MiB; patches 001–014). Go is 1.27.1,
CGO_ENABLED=0. This is native execution, not native CGo compilation.

Actual unconfigured Core exposes missing/not-collected/unknown with its fixed
named descriptor. Selected API, CLI and compiled Console agree on original
facts/attempts; passive service health and enablement remain unknown. Authentication,
method/body, hostile authority, literal/encoded/duplicate/empty/paging/probe
selector refusals are exercised against the actual endpoint.

All 18 published vectors drive actual CLI byte-for-byte output, including deliberate
whitespace, correct success/error exit and exactly one authenticated backend read.
The compiled Console consumes the synthetic reports and HTTP errors through real
loopback HTTP/login/cookies: full/fragment workspaces match exactly for fixed
responses; result, scope, freshness, latest collection and separately associated
attempt/fact times agree. Older-Core 404, pending, expired, invalid selectors,
unknown hostile values, malformed facts, generation mismatch and offline remove
inferred success/facts without fallback. Session/authority/query and unsupported
CLI selectors refuse before named reads. Global refresh uses only the existing
fixed shared scheduling endpoint. Every owned product process exits/reaps and
its listener can be rebound before temporary state disposal.

The initial portable bring-up corrected two checker assumptions before freezing
the native candidate: the existing Core startup banner and real read-time as_of
projection. A pinned generation fixes facts and original intervals while read-time
metadata can advance. Real full/fragment views therefore use independent identical
fact/interval assertions, while static synthetic responses retain exact workspace
parity. This changes no product contract or security policy.

Host foundation/lint/secrets, 79 Python regressions, normal CGo and pure-Go suites,
OpenBSD cross-builds and final host race pass. All nine bounded fuzz targets pass;
requested duration and actual execution counts are in the receipt. The existing
large history corpus completed only 76 executions in its ten-second run. Short
bounded mutation runs do not establish exhaustive coverage.

## Preservation and limits

Configuration, PF, forwarding flags, route topology and a bounded passive
accounting-name set remain unchanged. Route activity counters may vary; topology
is the comparison guard. The process census uses one ps invocation and host-side
canonicalization, avoiding startup-script evaluation and guest-sort appearance
races. This checks name sets, not instance identity or daemon function.
Bootstrap-key rejection, owned VM teardown and immutable baseline checks pass;
no host mounts or external test network were used. Preparation alone has a
15-second SSH connection allowance without retry, restored in finally. Existing
native-read/PF/rule/service/history/forwarding profiles keep their guards and
candidate-specific receipts; this distinct consumer profile does not upgrade them.
The earlier unqualified portable bring-up is not native evidence.

The first native attempt at `993958002d13cfb48c06995729c7d3927442ce6b` passed all
165 component groups, the eight consumer stages, controller refusal, preservation,
bootstrap refusal, teardown and base checks, but failed final source-closure
qualification. The VM recorded eleven shared bootstrap sources/fixtures absent
from the new driver's declared selection. That attempt remains unqualified. The
signed repair adds every shared bootstrap source to the selection and adds a
regression covering C/Go/text/Markdown inputs; the strict equality gate is retained.
The final complete run executes this repaired harness. No product/consumer Go
source, privilege, deadline or prior qualification gate changed in that repair.

This run uses actual unconfigured Core plus synthetic synchronized/unsynchronized/
stale/missing/error reports. It does not access the ntpd native/helper sockets,
qualify a real synchronized daemon, or prove native ntpd-to-browser success/fault/
recovery composition. HTTP assertions do not execute a browser engine or close
keyboard/no-JS/light-dark/motion/screen-reader acceptance. Installed identities/
services/reboot, sustained resources/hardware p95, independent packet forwarding,
other named predicates, Core #42 and full M1 remain open. No live fiber gateway,
NAS/compute host, clock/peer/service configuration or persistent service changed.
Private native streams, diagnostics and generated credentials remain ignored.
