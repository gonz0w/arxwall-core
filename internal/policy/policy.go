// SPDX-License-Identifier: BSD-3-Clause
// Package policy parses bounded unbound intent and compiles inert PF previews.
// It observes no topology and grants no plan, activation or permission capability.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"slices"
)

var (
	ErrInput       = errors.New("invalid policy candidate")
	ErrUnsupported = errors.New("unsupported policy candidate")
)

// Candidate has private immutable bytes. Its zero value is unavailable.
type Candidate struct{ data []byte }

func (c *Candidate) Canonical() []byte {
	if c == nil {
		return nil
	}
	return slices.Clone(c.data)
}
func (c *Candidate) Revision() string {
	if c == nil || len(c.data) == 0 {
		return ""
	}
	h := sha256.Sum256(append([]byte("arxwall-policy-v1\n"), c.data...))
	return "sha256:" + hex.EncodeToString(h[:])
}

type zone struct {
	transit  bool
	networks []netip.Prefix
}

func ParseCandidate(in []byte) (*Candidate, error) {
	v, e := decode(in, 256*1024)
	if e != nil {
		return nil, e
	}
	m, ok := object(v, "version", "profile", "zones", "services", "rules", "translations", "management_path")
	if !ok {
		return nil, ErrInput
	}
	if _, ok = integer(m["version"], 1, 1); !ok || text(m["profile"]) != "openbsd-7.9-routed-static-v1" {
		return nil, ErrInput
	}
	translations, ok := array(m["translations"], 0, 128)
	if !ok {
		return nil, ErrInput
	}
	if e := translationKinds(translations); e != nil {
		return nil, e
	}
	zones, ok := array(m["zones"], 1, 16)
	if !ok {
		return nil, ErrInput
	}
	services, ok := array(m["services"], 0, 256)
	if !ok {
		return nil, ErrInput
	}
	rules, ok := array(m["rules"], 0, 512)
	if !ok {
		return nil, ErrInput
	}
	zmap := map[string]zone{}
	interfaces := map[string]bool{}
	transit := 0
	for _, raw := range zones {
		z, ok := object(raw, "id", "name", "scope", "interfaces", "networks")
		if !ok || !identifier(text(z["id"])) || !display(text(z["name"])) {
			return nil, ErrInput
		}
		id := text(z["id"])
		if _, exists := zmap[id]; exists {
			return nil, ErrInput
		}
		scope := text(z["scope"])
		if scope != "local" && scope != "transit" {
			return nil, ErrInput
		}
		if scope == "transit" {
			transit++
			if transit > 1 {
				return nil, ErrInput
			}
		}
		names, ok := array(z["interfaces"], 1, 64)
		if !ok {
			return nil, ErrInput
		}
		for _, raw := range names {
			name := text(raw)
			if !iface(name) || interfaces[name] {
				return nil, ErrInput
			}
			interfaces[name] = true
		}
		if len(interfaces) > 64 {
			return nil, ErrInput
		}
		prefixes, ok := prefixes(z["networks"], "")
		if !ok {
			return nil, ErrInput
		}
		for _, previous := range zmap {
			for _, p := range prefixes {
				for _, q := range previous.networks {
					if p.Overlaps(q) {
						return nil, ErrInput
					}
				}
			}
		}
		zmap[id] = zone{scope == "transit", prefixes}
		sortStrings(names)
		sortStrings(z["networks"].([]any))
	}
	smap := map[string]string{}
	for _, raw := range services {
		s, ok := object(raw, "id", "name", "protocol", "ports", "icmp_types")
		if !ok || !identifier(text(s["id"])) || !display(text(s["name"])) {
			return nil, ErrInput
		}
		id, proto := text(s["id"]), text(s["protocol"])
		if _, exists := smap[id]; exists {
			return nil, ErrInput
		}
		ports, pok := array(s["ports"], 0, 32)
		types, tok := array(s["icmp_types"], 0, 32)
		if !pok || !tok {
			return nil, ErrInput
		}
		switch proto {
		case "tcp", "udp":
			if len(ports) == 0 || len(types) != 0 {
				return nil, ErrInput
			}
			last := uint64(0)
			for _, raw := range ports {
				p, ok := object(raw, "first", "last")
				if !ok {
					return nil, ErrInput
				}
				first, fok := integer(p["first"], 1, 65535)
				end, eok := integer(p["last"], 1, 65535)
				if !fok || !eok || first > end || first <= last {
					return nil, ErrInput
				}
				last = end
			}
		case "icmp", "icmp6":
			if len(types) == 0 || len(ports) != 0 {
				return nil, ErrInput
			}
			previous := -1
			for _, raw := range types {
				n, ok := integer(raw, 0, 255)
				if !ok || int(n) <= previous {
					return nil, ErrInput
				}
				previous = int(n)
			}
		default:
			return nil, ErrInput
		}
		smap[id] = proto
	}
	ids := map[string]bool{}
	for _, raw := range rules {
		r, ok := object(raw, "id", "name", "enabled", "action", "family", "source", "destination", "service_id", "log")
		if !ok || !identifier(text(r["id"])) || !display(text(r["name"])) {
			return nil, ErrInput
		}
		id := text(r["id"])
		if ids[id] {
			return nil, ErrInput
		}
		ids[id] = true
		if _, ok := r["enabled"].(bool); !ok {
			return nil, ErrInput
		}
		action, log, family := text(r["action"]), text(r["log"]), text(r["family"])
		if action != "allow" && action != "deny" || log != "none" && log != "bounded" || !validFamily(family) {
			return nil, ErrInput
		}
		proto, exists := smap[text(r["service_id"])]
		if !exists || proto == "icmp" && family != "ipv4" || proto == "icmp6" && family != "ipv6" {
			return nil, ErrInput
		}
		for _, key := range []string{"source", "destination"} {
			endpoint, ok := object(r[key], "zone_id", "cidrs")
			if !ok || !endpointOK(endpoint["zone_id"], endpoint["cidrs"], family, zmap) {
				return nil, ErrInput
			}
			sortStrings(endpoint["cidrs"].([]any))
		}
	}
	mgmt, ok := object(m["management_path"], "zone_id", "family", "source_cidrs", "destination_address", "destination_port", "transport_profile")
	if !ok {
		return nil, ErrInput
	}
	family := text(mgmt["family"])
	if !validFamily(family) || !endpointOK(mgmt["zone_id"], mgmt["source_cidrs"], family, zmap) || text(mgmt["transport_profile"]) != "fresh-authenticated-path-v1" {
		return nil, ErrInput
	}
	if _, ok = integer(mgmt["destination_port"], 1, 65535); !ok {
		return nil, ErrInput
	}
	address := text(mgmt["destination_address"])
	a, err := netip.ParseAddr(address)
	if err != nil || a.String() != address || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || address == "255.255.255.255" || (family == "ipv6") != a.Is6() {
		return nil, ErrInput
	}
	sortStrings(mgmt["source_cidrs"].([]any))
	if e := validateTranslations(translations, zmap, rules, services); e != nil {
		return nil, e
	}
	sortObjects(zones)
	sortObjects(services)
	return &Candidate{canonical(m)}, nil
}
func validFamily(s string) bool { return s == "ipv4" || s == "ipv6" }
func prefixes(v any, family string) ([]netip.Prefix, bool) {
	a, ok := array(v, 1, 64)
	if !ok {
		return nil, false
	}
	out := make([]netip.Prefix, 0, len(a))
	seen := map[string]bool{}
	for _, raw := range a {
		s := text(raw)
		p, e := netip.ParsePrefix(s)
		if e != nil || p.String() != s || p.Masked() != p || p.Addr().Is4In6() || p.Addr().Zone() != "" || family != "" && (family == "ipv6") != p.Addr().Is6() || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, p)
	}
	return out, true
}
func endpointOK(id, raw any, family string, zones map[string]zone) bool {
	z, exists := zones[text(id)]
	if !exists {
		return false
	}
	ps, ok := prefixes(raw, family)
	if !ok {
		return false
	}
	for _, p := range ps {
		if z.transit {
			continue
		}
		contained := false
		for _, q := range z.networks {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				contained = true
				break
			}
		}
		if !contained {
			return false
		}
	}
	return true
}
func display(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r >= 0x7f && r <= 0x9f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return false
		}
	}
	return true
}
func iface(s string) bool {
	if len(s) < 1 || len(s) > 15 {
		return false
	}
	for i, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '_') {
			continue
		}
		return false
	}
	return true
}
