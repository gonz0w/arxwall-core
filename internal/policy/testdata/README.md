# Independent literal vectors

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
