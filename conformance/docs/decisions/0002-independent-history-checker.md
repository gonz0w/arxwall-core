# Independent history and chart checks

Status: Implementation candidate. Date: 2026-10-09.
Related: [test design](../testing/M1-read-composition.md).

Extend the existing disposable read composition using public history v1, CLI
output and rendered Console HTTP responses. Import no product DTOs or packages.
The map-based decoder preserves JSON numbers and exact decimal strings; byte
differences use big integers and displayed rate rounding uses integer quotient/
remainder. Validate bounded windows, required nulls, source context/order,
identity clues, counter intervals and exact continuous differences. Unknown
source statuses/continuity suppress estimates, including the following interval.

Portable collection has no native history: require explicit absence in API/CLI/
HTML instead of manufacturing a series. Native OpenBSD uses explicitly selected
lo0 in the isolated guest, compares the last continuous pair to separately read
public counter/interface pages at both source generations, and checks exact CLI/
HTML agreement and pinned-history stability after a later refresh. Public counter
pages are the oracle here, not an independent physical packet meter. Native
resets/recreation and induced native collection failure remain separate work.

Run the actual selected Console against an owned loopback fixture backend with
seven pinned synthetic history vectors. Use private temporary authority/state and
fixed read responses; no collector or native configuration runs for the examples.
Compare every history table cell, exact totals/deltas/elapsed nanoseconds, source
generation, rate rounding, and all receive/send SVG segments. Read plot axes from
the public SVG, check time/rate placement within rounding tolerance, and require
absence of lines across missing/reset/identity/timing gaps. Genuine zero remains
on the baseline. Check escaped additive/hostile values and refusal of a corrupted
continuous delta. This is a scoped current HTML/SVG presentation check, not a
stable HTML API or a browser engine/accessibility qualification.

Retain existing auth/CSRF/restart/shutdown checks; add history selectors, absent
interface and restart expiry without fallback. Bound fixtures, responses, child
output and deadlines using the existing harness. Native qualification now also
runs independent decoder/HTML regressions and fuzz seeds, requiring named passes.
Fixture provenance is part of the selected source closure. A missing mandatory
composition/component assertion or failed VM isolation/cleanup cannot qualify.
