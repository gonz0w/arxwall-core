// SPDX-License-Identifier: BSD-3-Clause
// Package gatewaytxn coordinates one exclusive gateway owner. It has no HTTP,
// command execution or PF-only apply fallback.
package gatewaytxn

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

var ErrDrift = errors.New("gateway: stale generation or incomplete network evidence")

// Observations come from the owner, never the draft. Routes and VPNs exclude
// only the default routes and the owner's directly managed connected networks.
type Observations struct {
	Topology    string        // opaque boot, routing table, ownership and link identity
	Policy      string        // independently admitted policy identity for this bundle
	Ports       []string      // owned, distinct, available routed interfaces
	Tagged      *gateway.Link // observed working tagged path, including parent and tag
	Lease       string        // current DHCP WAN address with mask
	Delegation  string
	Routes, VPN []string
}

// Plan is a comparison token. It grants no permission to apply.
type Plan struct {
	Sequence            uint64
	Previous, Candidate string
	Evidence            [32]byte
	Attempt             [32]byte
}

func plan(current record, raw []byte, facts Observations) (Plan, error) {
	b, err := gateway.Compile(raw)
	if err != nil {
		return Plan{}, err
	}
	if b.ID == current.ID || facts.Topology == "" || facts.Policy == "" || len(facts.Ports) > 64 ||
		len(facts.Routes)+len(facts.VPN) > 512 || facts.Routes == nil || facts.VPN == nil {
		return Plan{}, ErrDrift
	}
	owned := map[string]bool{}
	for _, name := range facts.Ports {
		if name == "" || owned[name] {
			return Plan{}, ErrDrift
		}
		owned[name] = true
	}
	if !owned[b.WAN.Name] {
		return Plan{}, ErrDrift
	}
	for _, link := range b.Internal {
		if link.Tag == 0 {
			if !owned[link.Name] {
				return Plan{}, ErrDrift
			}
		} else if facts.Tagged == nil || facts.Tagged.Name != link.Name || facts.Tagged.Parent != link.Parent || facts.Tagged.Tag != link.Tag {
			return Plan{}, ErrDrift
		}
	}
	r, _ := gateway.Review(raw)
	d := r.Draft
	if b.WAN.IPv4 == "dhcp" {
		if facts.Lease == "" || d["wan_addr"] != "" && d["wan_addr"] != facts.Lease {
			return Plan{}, ErrDrift
		}
		d["wan_addr"] = facts.Lease
	} else if facts.Lease != "" {
		return Plan{}, ErrDrift
	}
	if d["delegation"] != "" && facts.Delegation != d["delegation"] {
		return Plan{}, ErrDrift
	}
	// Repeat validation with the observed lease, including forwarder loops.
	effective, err := json.Marshal(d)
	if err != nil {
		return Plan{}, ErrDrift
	}
	if _, err = gateway.Compile(effective); err != nil {
		return Plan{}, ErrDrift
	}
	for _, list := range [][]string{facts.Routes, facts.VPN} {
		for _, entry := range list {
			p, e := netip.ParsePrefix(entry)
			if e != nil || p.Bits() == 0 || p != p.Masked() || p.Addr().Is4In6() {
				return Plan{}, ErrDrift
			}
			for _, field := range []string{"wan_addr", "lan_addr", "dmz_addr", "delegation"} {
				if field == "dmz_addr" && len(b.Internal) == 1 || d[field] == "" {
					continue
				}
				if p.Overlaps(netip.MustParsePrefix(d[field])) {
					return Plan{}, ErrDrift
				}
			}
		}
	}
	data, e := json.Marshal(facts)
	if e != nil || len(data) > 65536 {
		return Plan{}, ErrDrift
	}
	return Plan{Sequence: current.Sequence, Previous: current.ID, Candidate: b.ID, Evidence: sha256.Sum256(data)}, nil
}
