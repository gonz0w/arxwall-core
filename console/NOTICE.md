# Source provenance

Repository foundation scripts, tool pins, commit hooks and regression tests derive
from the BSD Cloud project maintained by @gonz0w, as inspected on 2026-10-08.
They are BSD-3-Clause; LICENSE retains BSD Cloud and Arxwall copyrights.

External development tools and the Go/Python toolchains remain upstream works
with their own licenses and are installed only in ignored `.tools/`. URLs and
checksums identify selected artifacts. No HTMX, external runtime library, mapping
service or IDS/IPS engine is vendored in the foundation. Add upstream licenses,
source versions and hashes before future vendoring/distribution.

The Console CSS baseline derives from Horvium's first-party Console stylesheet,
BSD-3-Clause. Its copyright is retained in LICENSE; exact source revision/file
digest and adaptations are recorded in docs/ui/theme-provenance.json. No HTMX or
JavaScript is included in this first full-page implementation.

## Agent Temper method bundle

The eight upstream files listed in [.agent-temper/SOURCE.md](.agent-temper/SOURCE.md)
are unchanged from Agent Temper `588698ff019fbde5bfc01f426c02af66c4987b6d`.
Their complete BSD-3-Clause copyright, conditions and disclaimer are retained in
[.agent-temper/LICENSE](.agent-temper/LICENSE). The local source record and
manifest identify the import. Original project licensing in [LICENSE](LICENSE)
and all other notices remain unchanged; importing the method is not relicensing.

## Traffic chart preview

The test-only browser preview uses the unmodified uPlot 1.6.32 IIFE and CSS,
copyright (c) 2022 Leon Sorokin, under the [MIT license](third_party/uplot-LICENSE.txt).
The [inventory](third_party/uplot.json) pins revision, hashes and integrity
values. Arxwall's traffic.js adapter is BSD-3-Clause.
