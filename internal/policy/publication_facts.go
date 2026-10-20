// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"net/netip"
	"slices"
)

type publicationListener struct {
	address  netip.Addr
	protocol string
	port     uint64
	intent   map[string]any
}
type publicationFacts struct {
	listeners []publicationListener
	protected []netip.Prefix
}

func parsePublicationFacts(model map[string]any, in []byte, w *prefixWork) (*filterFacts, *publicationFacts, error) {
	v, e := decode(in, 64*1024)
	if e != nil {
		return nil, nil, ErrInput
	}
	m, ok := object(v, "version", "profile", "routing_domain", "management_zone_id", "interfaces", "routes", "protected_prefixes", "additional_gateway_addresses", "listeners")
	if !ok || text(m["profile"]) != "declared-static-publication-v1" {
		return nil, nil, ErrInput
	}
	base := map[string]any{}
	for _, key := range []string{"version", "routing_domain", "management_zone_id", "interfaces", "routes", "protected_prefixes", "additional_gateway_addresses"} {
		base[key] = m[key]
	}
	base["profile"] = "declared-static-v1"
	f, e := parseFilterFacts(model, canonical(base), w)
	if e != nil {
		return nil, nil, e
	}
	rows, ok := array(m["listeners"], 0, 128)
	if !ok {
		return nil, nil, ErrInput
	}
	info := &publicationFacts{}
	type identity struct {
		address  netip.Addr
		protocol string
		port     uint64
	}
	seen := map[identity]bool{}
	for _, raw := range rows {
		if !w.step() {
			return nil, nil, w.err
		}
		r, valid := object(raw, "address", "protocol", "port")
		if !valid {
			return nil, nil, ErrInput
		}
		a, err := netip.ParseAddr(text(r["address"]))
		proto := text(r["protocol"])
		port, valid := integer(r["port"], 1, 65535)
		if err != nil || a.String() != text(r["address"]) || a.Zone() != "" || a.Is4In6() || !valid || proto != "tcp" && proto != "udp" {
			return nil, nil, ErrInput
		}
		id := identity{a, proto, port}
		if seen[id] {
			return nil, nil, ErrInput
		}
		seen[id] = true
		info.listeners = append(info.listeners, publicationListener{a, proto, port, r})
	}
	slices.SortFunc(info.listeners, func(a, b publicationListener) int {
		if !w.step() {
			return 0
		}
		if n := compareText(a.address.String(), b.address.String()); n != 0 {
			return n
		}
		if n := compareText(a.protocol, b.protocol); n != 0 {
			return n
		}
		return int(a.port) - int(b.port)
	})
	if w.err != nil {
		return nil, nil, w.err
	}
	normalized := []any{}
	for _, l := range info.listeners {
		normalized = append(normalized, l.intent)
	}
	// Carry forward the base parser's normalized output, not the original input
	// order. Preserve the new profile/inventory in the separate facts identity.
	nv, err := decode(f.canonical, 64*1024)
	if err != nil {
		return nil, nil, ErrInput
	}
	full := nv.(map[string]any)
	full["profile"], full["listeners"] = "declared-static-publication-v1", normalized
	f.canonical = canonical(full)
	for _, raw := range full["protected_prefixes"].([]any) {
		if !w.step() {
			return nil, nil, w.err
		}
		info.protected = append(info.protected, netip.MustParsePrefix(text(raw)))
	}
	return f, info, nil
}
