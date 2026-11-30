# Independent literal vectors

`change-review-independent.json` and `change-review-oracle.py` were independently
authored and frozen before P-R01/1 Go implementation. They retain 64 exact
before/after review exports, revisions, hashes, counts and bounds, six nil/zero
refusals and 12 separately labeled private arithmetic cases. The largest valid
pair has two exact 262144-byte catalogs and 1824 complete changed entries; it is
not a native capacity/RSS claim. The standard-library oracle supports `--check`
and never imports/invokes Go. Product tests independently replay full snapshots
and rule positions and also traverse all existing accepted model/compiler
catalogs without modifying their historical expectations.

`independent.json` was produced by an independent design reviewer on 2026-10-20
using the retained BSD-licensed `oracle.py` and Python standard library. Product
tests read its literal expected bytes, digests and decisions; they never invoke
the oracle or derive expected values through the Go implementation. The retained
oracle covers three independently scoped suite models and regenerates JSON in
its own directory only if explicitly run; it is not part of runtime or tests.

All values are synthetic unbound intent. Matching bytes grant no native, caller,
namespace, peer, freshness, permission or readiness authority.

`filter-independent.json` initially contained24 accepted cases and30 refusals
independently authored before the F-L01/1 Go implementation. Two independent
route/empty-peer contract regressions were added during source review; all
original expectations remain unchanged. Its retained `filter-oracle.py` uses Python standard library only;
product tests read literal PF bytes, raw hashes, rule counts and canonical reviews.
The fixture contains24 accepted cases,32 classified refusals and13 source-only
packet-matrix expectations. Explicit manual `python3 filter-oracle.py --check`
checks reproducibility; tests never run it. These vectors establish source
serialization/intent expectations, not native PF parsing, actual packet effects,
trusted topology or activation/recovery support.

`source-nat-independent.json` and `source-nat-oracle.py` were independently
authored before F-S01/1 Go implementation. They retain 29 accepted cases, 41
classified refusals, 29 mathematical permission checks and seven source-only
tuple-reasoning cases. Product tests read literal Candidate/PF/review bytes and
hashes; they never invoke the Python oracle. The oracle's manual `--check` and a
separate integer-interval audit verify partition/exclusion/serialization claims,
including byte-exact F-L01 output for empty translations. No native PF simulation
or effect/port/resource qualification is implied.

The original P-M01 corpus is preserved unchanged. Its historically unsupported
nonempty source-NAT example is admitted by the later F-S01 parser extension; the
test now explicitly proves F-L01 refuses that Candidate rather than omitting
translation. All other original accepted/rejected expectations remain active.

`publication-independent.json` and `publication-oracle.py` were independently
authored and frozen before F-P01/1 Go implementation: 33 accepted, 64 refused,
33 permission checks, ten source-only tuple cases and separate prefix/work
boundaries. Complete Candidate/PF/review bytes and hashes include mixed SNAT,
post-translation port matching, ordinary direct-target access, prior-rule and
listener conflicts and unchanged old compiler refusal before facts. Tests never
run the oracle. Its retained independent formulas and finite audit do not prove
native syntax/state/traffic, listener absence, observed exposure or activation.

The original F-S01 literal files remain unchanged. Two original unsupported
publication negatives contain deliberately incomplete publication objects. With
the later F-P01 parser extension their expected class is now malformed supported
input (`ErrInput`), explicitly handled in the regression test; they are still
refused with no Candidate. No expected PF or canonical literal was rewritten.

`deny-sample-independent.json` and `deny-sample-oracle.py` were independently
frozen before L-P01/1 Go edits. The catalog has 26 accepted cases, 12 classified
refusals and eight source-only branch arguments. It retains hash-pinned original
publication literals and independently adds scalar denial predicates and adjacent
log selectors; it never imports/invokes Go or a product renderer. Manual `--check`
verifies reproducibility; product tests consume only literal bytes/hashes.
Cases include both families/protocols, disabled/empty/split intent, ordered quick
predecessors, mixed SNAT/publication, 32/33 selectors, exact input byte limits and
4096/4097 total native rules. Old catalogs and old compiler error ordering remain
unchanged. PF_MATCH metadata, rule positions and the decaying threshold are source
expectations, not observed final drops, strict input-rate/CPU/RSS bounds, owned
logging collection or native privacy/resource qualification.
