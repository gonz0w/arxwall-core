// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
	"strconv"
)

type filterZone struct {
	id, name, iface, table string
	index                  uint64
	transit                bool
	networks, addresses    []netip.Prefix
}
type filterRoute struct {
	prefix netip.Prefix
	iface  string
}
type filterFacts struct {
	canonical                          []byte
	zones                              []*filterZone
	byID                               map[string]*filterZone
	routes                             []filterRoute
	gateways, exclusions, localProtect []netip.Prefix
}

func canonicalPrefix(s string) (netip.Prefix, bool) {
	p, e := netip.ParsePrefix(s)
	return p, e == nil && p.String() == s && p == p.Masked() && !p.Addr().Is4In6() && p.Addr().Zone() == ""
}

func factPrefixes(v any, capItems int, w *prefixWork) ([]netip.Prefix, bool) {
	a, ok := array(v, 0, capItems)
	if !ok {
		return nil, false
	}
	out := []netip.Prefix{}
	seen := map[string]bool{}
	for _, v := range a {
		s := text(v)
		p, valid := canonicalPrefix(s)
		if !valid || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, p)
	}
	w.sortFactStrings(a)
	return out, w.err == nil
}

func (w *prefixWork) sortFactStrings(values []any) {
	slices.SortFunc(values, func(a, b any) int {
		if !w.step() {
			return 0
		}
		return compareText(text(a), text(b))
	})
}

func parseFilterFacts(model map[string]any, in []byte, w *prefixWork) (*filterFacts, error) {
	v, e := decode(in, 64*1024)
	if e != nil {
		return nil, ErrInput
	}
	m, ok := object(v, "version", "profile", "routing_domain", "management_zone_id", "interfaces", "routes", "protected_prefixes", "additional_gateway_addresses")
	if !ok {
		return nil, ErrInput
	}
	_, vok := integer(m["version"], 1, 1)
	_, rok := integer(m["routing_domain"], 0, 0)
	if !vok || !rok || text(m["profile"]) != "declared-static-v1" {
		return nil, ErrInput
	}
	f := &filterFacts{byID: map[string]*filterZone{}, exclusions: routedExclusions()}
	byName := map[string]*filterZone{}
	for i, raw := range model["zones"].([]any) {
		z := raw.(map[string]any)
		names := z["interfaces"].([]any)
		if len(names) != 1 || text(names[0]) == "lo0" {
			return nil, ErrUnsupported
		}
		ps, _ := prefixes(z["networks"], "")
		fz := &filterZone{id: text(z["id"]), name: text(z["name"]), iface: text(names[0]), transit: text(z["scope"]) == "transit", networks: ps, table: "arx_z" + twoDigits(i)}
		f.zones = append(f.zones, fz)
		f.byID[fz.id], byName[fz.iface] = fz, fz
		if !fz.transit {
			f.localProtect = append(f.localProtect, ps...)
		}
	}
	mgmt := model["management_path"].(map[string]any)
	if text(m["management_zone_id"]) != text(mgmt["zone_id"]) || f.byID[text(mgmt["zone_id"])].transit {
		return nil, ErrUnsupported
	}
	interfaces, ok := array(m["interfaces"], len(f.zones), len(f.zones))
	if !ok {
		return nil, ErrInput
	}
	indexes, seenNames, seenAddresses := map[uint64]bool{}, map[string]bool{}, map[netip.Addr]bool{}
	for _, raw := range interfaces {
		x, ok := object(raw, "name", "index", "addresses")
		if !ok {
			return nil, ErrInput
		}
		z := byName[text(x["name"])]
		idx, valid := integer(x["index"], 1, 1<<32-1)
		if z == nil || seenNames[text(x["name"])] || !valid || indexes[idx] {
			return nil, ErrInput
		}
		z.index, indexes[idx], seenNames[z.iface] = idx, true, true
		addresses, ok := array(x["addresses"], 1, 16)
		if !ok {
			return nil, ErrInput
		}
		ordinary, link := false, false
		for _, raw := range addresses {
			s := text(raw)
			p, e := netip.ParsePrefix(s)
			if e != nil || p.String() != s || p.Addr().Is4In6() || p.Addr().Zone() != "" || seenAddresses[p.Addr()] {
				return nil, ErrInput
			}
			a := p.Addr()
			seenAddresses[a] = true
			if a.Is6() && a.IsLinkLocalUnicast() {
				if p.Bits() < 10 {
					return nil, ErrInput
				}
				link = true
			} else {
				if w.contains(a, routedExclusions()) {
					return nil, ErrInput
				}
				contained := false
				for _, q := range z.networks {
					if !w.step() {
						return nil, ErrBudget
					}
					if q.Bits() <= p.Bits() && q.Contains(p.Masked().Addr()) {
						contained = true
						break
					}
				}
				if !contained {
					return nil, ErrInput
				}
				ordinary = true
			}
			z.addresses = append(z.addresses, p)
			f.gateways = append(f.gateways, hostPrefix(a))
			if a.Is4() && p.Bits() <= 30 {
				network := p.Masked().Addr()
				broadcast := network
				for bit := p.Bits(); bit < 32; bit++ {
					broadcast = flipped(broadcast, bit)
				}
				f.exclusions = append(f.exclusions, hostPrefix(network), hostPrefix(broadcast))
			}
		}
		if !ordinary || hasFamily(z.networks, true) && !link {
			return nil, ErrInput
		}
		w.sortFactStrings(addresses)
		if w.err != nil {
			return nil, w.err
		}
	}
	slices.SortFunc(interfaces, func(a, b any) int {
		return compareText(text(a.(map[string]any)["name"]), text(b.(map[string]any)["name"]))
	})
	protected, ok := factPrefixes(m["protected_prefixes"], 64, w)
	if w.err != nil {
		return nil, w.err
	}
	if !ok {
		return nil, ErrInput
	}
	f.localProtect = append(f.localProtect, protected...)
	additional, ok := array(m["additional_gateway_addresses"], 0, 64)
	if !ok {
		return nil, ErrInput
	}
	for _, raw := range additional {
		s := text(raw)
		a, e := netip.ParseAddr(s)
		if e != nil || a.String() != s || a.Zone() != "" || a.Is4In6() || seenAddresses[a] || w.contains(a, f.exclusions) {
			return nil, ErrInput
		}
		seenAddresses[a] = true
		f.gateways = append(f.gateways, hostPrefix(a))
	}
	w.sortFactStrings(additional)
	if w.err != nil {
		return nil, w.err
	}
	for _, z := range f.zones {
		for _, p := range z.addresses {
			if !p.Addr().IsLinkLocalUnicast() && w.contains(p.Addr(), f.exclusions) {
				return nil, ErrInput
			}
		}
	}
	routes, ok := array(m["routes"], 0, 256)
	if !ok {
		return nil, ErrInput
	}
	seenRoutes := map[netip.Prefix]bool{}
	for _, raw := range routes {
		r, ok := object(raw, "prefix", "interface")
		if !ok {
			return nil, ErrInput
		}
		p, valid := canonicalPrefix(text(r["prefix"]))
		if !valid {
			return nil, ErrInput
		}
		name := text(r["interface"])
		if seenRoutes[p] || byName[name] == nil {
			return nil, ErrRoute
		}
		seenRoutes[p] = true
		f.routes = append(f.routes, filterRoute{p, name})
	}
	slices.SortFunc(routes, func(a, b any) int {
		if !w.step() {
			return 0
		}
		x, y := a.(map[string]any), b.(map[string]any)
		return compareText(text(x["prefix"]), text(y["prefix"]))
	})
	if w.err != nil {
		return nil, w.err
	}
	f.canonical = canonical(m)
	f.gateways = w.normalize(f.gateways)
	f.localProtect = w.normalize(f.localProtect)
	f.exclusions = w.normalize(append(f.exclusions, f.gateways...))
	if w.err != nil {
		return nil, w.err
	}
	return f, nil
}

func twoDigits(i int) string {
	s := strconv.Itoa(i)
	if i < 10 {
		return "0" + s
	}
	return s
}
func hasFamily(ps []netip.Prefix, v6 bool) bool {
	for _, p := range ps {
		if p.Addr().Is6() == v6 {
			return true
		}
	}
	return false
}

func (f *filterFacts) route(ps []netip.Prefix, iface string, w *prefixWork) error {
	for _, p := range ps {
		best, name := -1, ""
		for _, r := range f.routes {
			if !w.step() {
				return ErrBudget
			}
			if r.prefix.Bits() <= p.Bits() && r.prefix.Contains(p.Addr()) && r.prefix.Bits() > best {
				best, name = r.prefix.Bits(), r.iface
			}
		}
		if name != iface {
			return ErrRoute
		}
		for _, r := range f.routes {
			if !w.step() {
				return ErrBudget
			}
			if r.prefix.Bits() > p.Bits() && r.prefix.Overlaps(p) && r.iface != iface {
				return ErrRoute
			}
		}
	}
	return nil
}
