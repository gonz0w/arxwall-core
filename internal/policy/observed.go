// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
)

// FactsFromObserved derives compiler DATA from a root-owned-channel snapshot
// and protected selected-confirmed facts. It observes nothing and grants no
// native authority. Only the guardian can establish the inputs' provenance.
func FactsFromObserved(c *Candidate, protected, snapshot []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInput
	}
	v, e := decode(c.data, 256*1024)
	if e != nil {
		return nil, e
	}
	model := v.(map[string]any)
	v, e = decode(protected, 64*1024)
	if e != nil {
		return nil, e
	}
	base, ok := object(v, "version", "profile", "routing_domain", "management_zone_id", "interfaces", "routes", "protected_prefixes", "additional_gateway_addresses", "listeners")
	if !ok || text(base["profile"]) != "declared-static-publication-v1" {
		return nil, ErrInput
	}
	if _, ok := integer(base["version"], 1, 1); !ok {
		return nil, ErrInput
	}
	if _, ok := integer(base["routing_domain"], 0, 0); !ok {
		return nil, ErrUnsupported
	}
	v, e = decode(snapshot, 64*1024)
	if e != nil {
		return nil, e
	}
	s, ok := object(v, "version", "profile", "routing_domain", "interfaces", "routes", "listeners")
	if !ok || text(s["profile"]) != "observed-openbsd80-static-v1" {
		return nil, ErrInput
	}
	if _, ok := integer(s["version"], 1, 1); !ok {
		return nil, ErrInput
	}
	if _, ok := integer(s["routing_domain"], 0, 0); !ok {
		return nil, ErrUnsupported
	}
	rows, ok := array(s["interfaces"], 1, 128)
	if !ok {
		return nil, ErrInput
	}
	type iface struct {
		row          map[string]any
		index, flags uint64
		addresses    []any
	}
	all := map[string]iface{}
	indexes := map[uint64]bool{}
	assigned := map[netip.Addr]bool{}
	addresses := 0
	for _, raw := range rows {
		r, ok := object(raw, "name", "index", "flags", "xflags", "mtu", "addresses")
		if !ok {
			return nil, ErrInput
		}
		name := text(r["name"])
		index, ok := integer(r["index"], 1, 1<<32-1)
		if !ok || len(name) == 0 || len(name) > 15 || all[name].row != nil || indexes[index] {
			return nil, ErrInput
		}
		for _, b := range []byte(name) {
			if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.') {
				return nil, ErrInput
			}
		}
		flags, ok := integer(r["flags"], 0, 1<<32-1)
		if !ok {
			return nil, ErrInput
		}
		if _, ok = integer(r["xflags"], 0, 1<<32-1); !ok {
			return nil, ErrInput
		}
		mtu, ok := integer(r["mtu"], 0, 1<<32-1)
		if !ok {
			return nil, ErrInput
		}
		ips, ok := array(r["addresses"], 0, 1024)
		if !ok {
			return nil, ErrInput
		}
		// Inactive pseudo-interfaces such as enc0 have no MTU on OpenBSD.
		if mtu == 0 && (flags&1 != 0 || len(ips) != 0) {
			return nil, ErrInput
		}
		addresses += len(ips)
		if addresses > 1024 {
			return nil, ErrInput
		}
		for _, raw := range ips {
			p, e := netip.ParsePrefix(text(raw))
			if e != nil || p.String() != text(raw) || p.Addr().Is4In6() || p.Addr().Zone() != "" || assigned[p.Addr()] {
				return nil, ErrInput
			}
			assigned[p.Addr()] = true
		}
		all[name] = iface{row: r, index: index, flags: flags, addresses: ips}
		indexes[index] = true
	}
	selected := map[string]bool{}
	interfaces := []any{}
	for _, raw := range model["zones"].([]any) {
		z := raw.(map[string]any)
		names := z["interfaces"].([]any)
		if len(names) != 1 {
			return nil, ErrUnsupported
		}
		name := text(names[0])
		i := all[name]
		if i.row == nil || selected[name] {
			return nil, ErrUnsupported
		}
		xflags, _ := integer(i.row["xflags"], 0, 1<<32-1)
		// Existing static profile: UP, no loopback/P2P; no autoconf/MPLS/monitor.
		// MBUF_64BIT/LRO and internal flag meanings remain bound as observed DATA.
		if i.flags&1 == 0 || i.flags&(8|16) != 0 || xflags&^(uint64(0x7ff)) != 0 || xflags&(0x4|0x8|0x20|0x80|0x100) != 0 {
			return nil, ErrUnsupported
		}
		selected[name] = true
		interfaces = append(interfaces, map[string]any{"name": name, "index": filterNumber(int(i.index)), "addresses": i.addresses})
	}
	w := &prefixWork{}
	excluded := func(p netip.Prefix) bool {
		for _, q := range routedExclusions() {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
	extra := []any{}
	for name, i := range all {
		if !selected[name] {
			for _, raw := range i.addresses {
				p, _ := netip.ParsePrefix(text(raw))
				if !excluded(hostPrefix(p.Addr())) {
					extra = append(extra, p.Addr().String())
				}
			}
		}
	}
	oldExtra, ok := array(base["additional_gateway_addresses"], 0, 64)
	if !ok {
		return nil, ErrInput
	}
	for _, raw := range oldExtra {
		a, e := netip.ParseAddr(text(raw))
		if e != nil || a.String() != text(raw) || !assigned[a] {
			return nil, ErrRoute
		}
	}
	if len(extra) > 64 {
		return nil, ErrBudget
	}
	w.sortFactStrings(extra)
	protectedPrefixes, ok := factPrefixes(base["protected_prefixes"], 64, w)
	if !ok {
		return nil, ErrInput
	}
	_ = protectedPrefixes
	routes, ok := array(s["routes"], 0, 4096)
	if !ok {
		return nil, ErrInput
	}
	type route struct {
		p     netip.Prefix
		name  string
		flags uint64
	}
	ordinary, neighbors := []route{}, []route{}
	seen := map[netip.Prefix]bool{}
	for _, raw := range routes {
		r, ok := object(raw, "prefix", "interface", "flags", "priority", "gateway", "expires", "mtu")
		if !ok {
			return nil, ErrInput
		}
		prefix := text(r["prefix"])
		name := text(r["interface"])
		flags, fok := integer(r["flags"], 0, 1<<32-1)
		priority, pok := integer(r["priority"], 0, 255)
		expiry, eok := integer(r["expires"], 0, 1<<63-1)
		_, mok := integer(r["mtu"], 0, 1<<32-1)
		if !fok || !pok || !eok || !mok || all[name].row == nil {
			return nil, ErrRoute
		}
		gateway := text(r["gateway"])
		if name == "lo0" && all[name].flags&8 != 0 && gateway == "::1" && flags == 0x84b && priority == 8 && expiry == 0 {
			// OpenBSD netstart installs these reject routes. They provide no
			// forwarding path and include one otherwise unsupported mapped prefix.
			switch prefix {
			case "::ffff:0.0.0.0/96", "2002::/24", "2002:7f00::/24", "2002:e000::/20", "2002:ff00::/24":
				continue
			}
		}
		p, ok := canonicalPrefix(prefix)
		if !ok {
			return nil, ErrRoute
		}
		if gateway != "" {
			a, e := netip.ParseAddr(gateway)
			if e != nil || a.String() != gateway || a.Is4In6() || a.Zone() != "" || a.Is4() != p.Addr().Is4() {
				return nil, ErrRoute
			}
		}
		if excluded(p) {
			continue
		}
		if flags&0x200000 != 0 {
			if p.Bits() != p.Addr().BitLen() || !assigned[p.Addr()] {
				return nil, ErrRoute
			}
			continue
		}
		if flags&0x400000 != 0 {
			valid := false
			for _, ip := range all[name].addresses {
				a, _ := netip.ParsePrefix(text(ip))
				if a.Addr().Is4() && p.Addr().Is4() && p.Bits() == 32 && a.Bits() <= 30 {
					b := a.Masked().Addr().As4()
					n := p.Addr().As4()
					match := true
					for bit := 0; bit < 32; bit++ {
						want := (b[bit/8] >> uint(7-bit%8)) & 1
						if bit >= a.Bits() {
							want = 1
						}
						if (n[bit/8]>>uint(7-bit%8))&1 != want {
							match = false
							break
						}
					}
					valid = valid || match
				}
			}
			if !valid {
				return nil, ErrRoute
			}
			continue
		}
		if flags&0x40000 != 0 || flags&^uint64(0x830d47) != 0 || flags&1 == 0 || priority&0x80 != 0 {
			return nil, ErrUnsupported
		}
		if flags&2 != 0 && gateway == "" {
			return nil, ErrRoute
		}
		if flags&(0x400|0x10000|0x20000) != 0 {
			if p.Bits() != p.Addr().BitLen() {
				return nil, ErrRoute
			}
			neighbors = append(neighbors, route{p, name, flags})
			continue
		}
		if expiry != 0 {
			return nil, ErrUnsupported
		}
		if !selected[name] || seen[p] || priority != 4 && priority != 8 && priority != 1 {
			return nil, ErrRoute
		}
		seen[p] = true
		ordinary = append(ordinary, route{p, name, flags})
	}
	for _, r := range neighbors {
		best := -1
		name := ""
		for _, q := range ordinary {
			if !w.step() {
				return nil, ErrBudget
			}
			if q.p.Contains(r.p.Addr()) && q.p.Bits() > best {
				best = q.p.Bits()
				name = q.name
			}
		}
		if name != r.name {
			return nil, ErrRoute
		}
	}
	outRoutes := []any{}
	for _, r := range ordinary {
		outRoutes = append(outRoutes, map[string]any{"prefix": r.p.String(), "interface": r.name})
	}
	if len(outRoutes) > 256 {
		return nil, ErrBudget
	}
	listeners, ok := array(s["listeners"], 0, 128)
	if !ok {
		return nil, ErrInput
	}
	if text(model["profile"]) == managedProfile {
		b, err := serviceBundle(model)
		if err != nil {
			return nil, err
		}
		if err := projectStatic(b, interfaces, assigned); err != nil {
			return nil, err
		}
	}
	// The existing strict parser validates/canonicalizes every tuple and conflict.
	facts := map[string]any{"version": filterNumber(1), "profile": "declared-static-publication-v1", "routing_domain": filterNumber(0), "management_zone_id": model["management_path"].(map[string]any)["zone_id"], "interfaces": interfaces, "routes": outRoutes, "protected_prefixes": base["protected_prefixes"], "additional_gateway_addresses": extra, "listeners": listeners}
	preview, _, e := parsePublicationFacts(model, canonical(facts), w)
	if e != nil {
		return nil, e
	}
	result := slices.Clone(preview.canonical)
	if len(result) > 64*1024 {
		return nil, ErrBudget
	}
	return result, nil
}
