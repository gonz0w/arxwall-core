# Dependency policy

Prefer OpenBSD base facilities and Go's standard library. There are no external
Go runtime dependencies in the foundation. HTMX 2.0.11 is the NAS reference
baseline to verify and vendor with upstream license/hash when Console implementation
begins; it is not downloaded or shipped by M0.

Pinned development tools copied from the FWS baseline: Go 1.27.2, Python 3.14.7,
PyYAML 6.0.3, actionlint 1.7.11, ShellCheck 0.11.0, Gitleaks 8.30.1 and GitHub
runner 2.337.0 for macOS ARM64. Artifact URLs and SHA-256 hashes live in
`tools/pins.json`, `tools/go-artifacts.json`, `tools/requirements-ci.txt` and the
Core runner manager. These are reproducible selected inputs, not claims of the
latest versions. Refresh advisories/compatibility before product milestones.

New runtime libraries, external applications, policy feeds and native components
require the [dependency and mapping decision](../adr/0003-dependencies-and-mappings.md)
and an applicable Test Design. No CDN, SPA/UI kit, Linux container runtime or
compulsory external monitoring stack is introduced implicitly.

Copied foundation code retains the BSD Cloud copyright in LICENSE. Record future
third-party code/licenses/hashes in NOTICE and an inventory. Release preparation
includes a dependency inventory and vulnerability review; a clean scanner alone
is insufficient acceptance.

The [dashboard roadmap](../milestones/dashboard-roadmap.md) selects uPlot for
future Console time-series enhancement. Selection is settled; no library or
asset is installed by this planning change. Before implementation, approve the
scoped PRD/EDD/Test Design and applicable dependency/integration ADR, pin an exact
upstream JS/CSS distribution with source/version/hashes, retain its MIT copyright
and license notices, and record inventory, advisory review and upgrade/removal.
Use local serving and a small project-owned adapter; qualify existing CSP,
authentication, no-JS semantics and repeated HTMX cleanup. No runtime CDN, Node
requirement, second chart engine, framework, UI kit or animation library follows
from selection. HTML/CSS and bounded server-generated SVG cover other visuals.

M1 native research uses the existing QEMU 11.1.1 host installation and the
checksum-pinned OpenBSD 7.9 builder image recorded in `tools/native-vm.json`.
[Provenance](../../tools/native-vm-provenance.json) records the inspected FWS
launcher/image pins. The guest base C compiler builds research-only libc probes.
No external Go module, production helper/native binding, package installation or
Arxwall appliance image is selected by this test infrastructure.

The next M1 candidate adds a first-party CGo binding to base libc under
[ADR 0004](../adr/0004-openbsd-libc-security-binding.md), with its
[native Test Design](../milestones/M1/native-bindings-TDD.md). It adds no external
module or runtime library. It does not select a complete helper execution policy;
native component evidence is separate from full M1 and release qualification.

[ADR 0005](../adr/0005-pf-read-helper.md) extends those first-party wrappers with
fixed PF status reads and permanent credential drop. The base PF header is a native
ABI input, recorded in qualification receipts; no new external library is added.

[ADR 0006](../adr/0006-unprivileged-inventory.md) adds fixed unprivileged base
reads and a first-party CGo waitid wrapper for process-group cleanup before child
reaping. It links only base libc; no external runtime module is introduced. Native
header/kernel inputs and independent read oracles belong to component evidence.
