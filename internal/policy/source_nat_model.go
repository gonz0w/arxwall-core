// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
)

// Refuse unsupported kinds before interpreting their shape. The closed decoder
// has already rejected ambiguous JSON and malformed text.
func translationKinds(translations []any) error {
	for _, raw := range translations {
		m, ok := raw.(map[string]any)
		if !ok {
			return ErrInput
		}
		kind, exists := m["kind"]
		if !exists {
			return ErrUnsupported
		}
		s, ok := kind.(string)
		if !ok {
			return ErrInput
		}
		if s != "source-nat-ipv4" && s != "publish-ipv4" {
			return ErrUnsupported
		}
	}
	return nil
}

type sourceNATSelector struct {
	source, egress string
	prefix         netip.Prefix
}

func validateSourceNAT(translations []any, zones map[string]zone) error {
	ids := map[string]bool{}
	selectors := []sourceNATSelector{}
	for _, raw := range translations {
		t, ok := object(raw, "id", "kind", "source_zone_id", "source_cidrs", "egress_zone_id", "translated_address")
		if !ok || !identifier(text(t["id"])) || ids[text(t["id"])] {
			return ErrInput
		}
		ids[text(t["id"])] = true
		sid, eid := text(t["source_zone_id"]), text(t["egress_zone_id"])
		source, sok := zones[sid]
		egress, eok := zones[eid]
		if !sok || !eok {
			return ErrInput
		}
		if source.transit || !egress.transit || sid == eid {
			return ErrUnsupported
		}
		if !endpointOK(t["source_zone_id"], t["source_cidrs"], "ipv4", zones) {
			return ErrInput
		}
		a, err := netip.ParseAddr(text(t["translated_address"]))
		if err != nil || !a.Is4() || a.String() != text(t["translated_address"]) {
			return ErrInput
		}
		for _, p := range routedExclusions() {
			if p.Contains(a) {
				return ErrInput
			}
		}
		ps, _ := prefixes(t["source_cidrs"], "ipv4")
		for _, p := range ps {
			selectors = append(selectors, sourceNATSelector{sid, eid, p})
		}
		sortStrings(t["source_cidrs"].([]any))
	}
	// At most 128*64 entries. Numeric order exposes overlaps; bytewise CIDR
	// serialization order can separate a containing prefix from its child.
	slices.SortFunc(selectors, func(a, b sourceNATSelector) int {
		if n := compareText(a.source, b.source); n != 0 {
			return n
		}
		if n := compareText(a.egress, b.egress); n != 0 {
			return n
		}
		if n := a.prefix.Addr().Compare(b.prefix.Addr()); n != 0 {
			return n
		}
		return a.prefix.Bits() - b.prefix.Bits()
	})
	for i := 1; i < len(selectors); i++ {
		a, b := selectors[i-1], selectors[i]
		if a.source == b.source && a.egress == b.egress && a.prefix.Overlaps(b.prefix) {
			return ErrInput
		}
	}
	sortObjects(translations)
	return nil
}
