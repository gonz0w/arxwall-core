// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
)

const sourceNATProfile = "openbsd-7.9-routed-static-snat-v1"

type sourceNATBinding struct {
	intent         map[string]any
	source, egress string
	address        string
	prefixes       []netip.Prefix
	labels         []any
}

type sourceFragment struct {
	prefix      netip.Prefix
	translation *sourceNATBinding
}

// CompileSourceNAT adds explicit static IPv4 TCP/UDP source translation only to
// authorized egress passes. It performs no native observation, I/O or activation.
func CompileSourceNAT(candidate *Candidate, declaredFactsJSON []byte) (*FilterPreview, error) {
	return compilePolicy(candidate, declaredFactsJSON, sourceNATMode)
}

func bindSourceNAT(model map[string]any, f *filterFacts, w *prefixWork) ([]*sourceNATBinding, error) {
	out := []*sourceNATBinding{}
	for _, raw := range model["translations"].([]any) {
		t := raw.(map[string]any)
		if text(t["kind"]) != "source-nat-ipv4" {
			continue
		}
		source, egress := f.byID[text(t["source_zone_id"])], f.byID[text(t["egress_zone_id"])]
		address := netip.MustParseAddr(text(t["translated_address"]))
		owned := false
		for _, p := range egress.addresses {
			if !w.step() {
				return nil, w.err
			}
			owned = owned || p.Addr() == address
		}
		if !owned {
			return nil, ErrUnsupported
		}
		ps, _ := prefixes(t["source_cidrs"], "ipv4")
		ps = w.subtract(ps, f.exclusions)
		if w.err != nil {
			return nil, w.err
		}
		if len(ps) == 0 {
			return nil, ErrUnsupported
		}
		if e := f.route(ps, source.iface, w); e != nil {
			return nil, e
		}
		out = append(out, &sourceNATBinding{intent: t, source: source.id, egress: egress.id, address: address.String(), prefixes: ps, labels: []any{}})
	}
	return out, nil
}

func plainFragments(ps []netip.Prefix) []sourceFragment {
	out := make([]sourceFragment, 0, len(ps))
	for _, p := range ps {
		out = append(out, sourceFragment{prefix: p})
	}
	return out
}

func (w *prefixWork) intersect(a, b []netip.Prefix) []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range a {
		for _, q := range b {
			if !w.step() {
				return nil
			}
			if p.Overlaps(q) {
				if p.Bits() < q.Bits() {
					out = w.append(out, q)
				} else {
					out = w.append(out, p)
				}
				if w.err != nil {
					return nil
				}
			}
		}
	}
	return w.normalize(out)
}

func partitionSourceNAT(ps []netip.Prefix, source, egress, protocol string, bindings []*sourceNATBinding, w *prefixWork) ([]sourceFragment, error) {
	out := []sourceFragment{}
	remainder := slices.Clone(ps)
	appendFragment := func(p netip.Prefix, b *sourceNATBinding) bool {
		if !w.step() || len(out) == maxFilterPrefixes {
			w.err = ErrBudget
			return false
		}
		out = append(out, sourceFragment{p, b})
		return true
	}
	for _, b := range bindings {
		if b.source != source || b.egress != egress {
			continue
		}
		selected := w.intersect(ps, b.prefixes)
		if w.err != nil {
			return nil, w.err
		}
		if len(selected) == 0 {
			continue
		}
		if protocol != "tcp" && protocol != "udp" {
			return nil, ErrUnsupported
		}
		for _, p := range selected {
			if !appendFragment(p, b) {
				return nil, w.err
			}
		}
		remainder = w.subtract(remainder, b.prefixes)
		if w.err != nil {
			return nil, w.err
		}
	}
	for _, p := range remainder {
		if !appendFragment(p, nil) {
			return nil, w.err
		}
	}
	slices.SortFunc(out, func(a, b sourceFragment) int {
		if !w.step() {
			return 0
		}
		return compareText(a.prefix.String(), b.prefix.String())
	})
	if w.err != nil {
		return nil, w.err
	}
	return out, nil
}

func fragmentValues(fragments []sourceFragment) []any {
	out := make([]any, 0, len(fragments))
	for _, f := range fragments {
		id, address := "", ""
		if f.translation != nil {
			id, address = text(f.translation.intent["id"]), f.translation.address
		}
		out = append(out, map[string]any{"source_cidr": f.prefix.String(), "translation_id": id, "translated_address": address})
	}
	return out
}

func sourceNATReview(bindings []*sourceNATBinding) []any {
	out := make([]any, 0, len(bindings))
	for _, b := range bindings {
		disposition := "no_authorized_allow"
		if len(b.labels) > 0 {
			disposition = "emitted"
		}
		out = append(out, map[string]any{"intent": b.intent, "source_cidrs": prefixValues(b.prefixes), "disposition": disposition, "native_rule_count": filterNumber(len(b.labels)), "labels": b.labels})
	}
	return out
}
