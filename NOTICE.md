# Source provenance

Repository foundation scripts, tool pins, commit hooks and regression tests derive
from the BSD Cloud project maintained by @gonz0w, as inspected on 2026-10-08.
They are BSD-3-Clause; LICENSE retains BSD Cloud and Arxwall copyrights.

External development tools and the Go/Python toolchains remain upstream works
with their own licenses and are installed only in ignored `.tools/`. URLs and
checksums identify selected artifacts. No HTMX, external runtime library, mapping
service or IDS/IPS engine is vendored in the foundation. Add upstream licenses,
source versions and hashes before future vendoring/distribution.

The disposable native research launcher adapts QEMU/SSH bootstrap from BSD Cloud.
[Native VM provenance](tools/native-vm-provenance.json) records the inspected
source revision and hashes. Its reviewed builder-image inputs stay in ignored
`.tools/`; the third-party image is test infrastructure, not an Arxwall image.

## Agent Temper method bundle

The eight upstream files listed in [.agent-temper/SOURCE.md](.agent-temper/SOURCE.md)
are unchanged from Agent Temper `588698ff019fbde5bfc01f426c02af66c4987b6d`.
Their complete BSD-3-Clause copyright, conditions and disclaimer are retained in
[.agent-temper/LICENSE](.agent-temper/LICENSE). The local source record and
manifest identify the import. Original project licensing in [LICENSE](LICENSE)
and all other notices remain unchanged; importing the method is not relicensing.
