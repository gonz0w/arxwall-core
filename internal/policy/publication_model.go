// SPDX-License-Identifier: BSD-3-Clause
package policy

import "net/netip"

func ordinaryIPv4(raw any) (netip.Addr, bool) {
	a, e := netip.ParseAddr(text(raw))
	if e != nil || !a.Is4() || a.String() != text(raw) {
		return netip.Addr{}, false
	}
	for _, p := range routedExclusions() {
		if p.Contains(a) {
			return netip.Addr{}, false
		}
	}
	return a, true
}

func validateTranslations(translations []any, zones map[string]zone, rules, services []any) error {
	ids := map[string]bool{}
	snats := []any{}
	rmap, smap := map[string]map[string]any{}, map[string]map[string]any{}
	for _, raw := range rules {
		r := raw.(map[string]any)
		rmap[text(r["id"])] = r
	}
	for _, raw := range services {
		s := raw.(map[string]any)
		smap[text(s["id"])] = s
	}
	type publicTuple struct {
		ingress, address, protocol string
		port                       uint64
	}
	public := map[publicTuple]bool{}
	for _, raw := range translations {
		t := raw.(map[string]any) // Closed kind admission precedes this function.
		id := text(t["id"])
		if !identifier(id) || ids[id] {
			return ErrInput
		}
		ids[id] = true
		if text(t["kind"]) == "source-nat-ipv4" {
			snats = append(snats, raw)
			continue
		}
		if _, ok := object(raw, "id", "kind", "ingress_zone_id", "external_address", "external_port", "protocol", "target_zone_id", "target_address", "target_port", "access_rule_id"); !ok {
			return ErrInput
		}
		in, iok := zones[text(t["ingress_zone_id"])]
		out, ook := zones[text(t["target_zone_id"])]
		if !iok || !ook {
			return ErrInput
		}
		if !in.transit || out.transit || text(t["ingress_zone_id"]) == text(t["target_zone_id"]) {
			return ErrUnsupported
		}
		ea, eok := ordinaryIPv4(t["external_address"])
		ta, tok := ordinaryIPv4(t["target_address"])
		contains := func(ps []netip.Prefix, a netip.Addr) bool {
			for _, p := range ps {
				if p.Contains(a) {
					return true
				}
			}
			return false
		}
		if !eok || !tok || !contains(in.networks, ea) || !contains(out.networks, ta) {
			return ErrInput
		}
		ep, epok := integer(t["external_port"], 1, 65535)
		tp, tpok := integer(t["target_port"], 1, 65535)
		proto := text(t["protocol"])
		if !epok || !tpok || proto != "tcp" && proto != "udp" {
			return ErrInput
		}
		key := publicTuple{text(t["ingress_zone_id"]), ea.String(), proto, ep}
		if public[key] {
			return ErrInput
		}
		public[key] = true
		r := rmap[text(t["access_rule_id"])]
		if r == nil || !r["enabled"].(bool) || text(r["action"]) != "allow" || text(r["family"]) != "ipv4" {
			return ErrInput
		}
		src, dst := r["source"].(map[string]any), r["destination"].(map[string]any)
		ps := dst["cidrs"].([]any)
		s := smap[text(r["service_id"])]
		ports := s["ports"].([]any)
		if text(src["zone_id"]) != text(t["ingress_zone_id"]) || text(dst["zone_id"]) != text(t["target_zone_id"]) || len(ps) != 1 || text(ps[0]) != ta.String()+"/32" || text(s["protocol"]) != proto || len(ports) != 1 {
			return ErrInput
		}
		port := ports[0].(map[string]any)
		first, _ := integer(port["first"], 1, 65535)
		last, _ := integer(port["last"], 1, 65535)
		if first != tp || last != tp {
			return ErrInput
		}
	}
	if e := validateSourceNAT(snats, zones); e != nil {
		return e
	}
	sortObjects(translations)
	return nil
}
