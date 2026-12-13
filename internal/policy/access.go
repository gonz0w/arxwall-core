// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
)

var (
	ErrAccessQuery = errors.New("supply one fresh flow with two distinct zones, numeric addresses and tcp or udp with a destination port, or echo without a port")
	ErrAccessPath  = errors.New("check zone membership, address family, exclusions and gateway addresses. Use the translated destination for a port forward")
)

// AccessReview covers one fresh routed request after destination translation.
// Matches are in policy order. The first decides. Only a successful review
// with no matches means default deny. No live state or return path is inferred.
type AccessReview struct {
	Flow                          AccessFlow
	PolicyRevision, FactsRevision string
	Matches                       []AccessMatch
	SourceNAT, TranslatedAddress  string
	Gaps                          []string
}

type AccessFlow struct {
	From, To            string
	Source, Destination netip.Addr
	Protocol            string
	Port                uint16
}

type AccessMatch struct {
	Position            int
	ID, Action, Service string
}

func parseAccessFlow(data []byte) (AccessFlow, error) {
	value, err := decode(data, 1024)
	if err != nil {
		return AccessFlow{}, ErrAccessQuery
	}
	keys := []string{"from", "source", "to", "destination", "protocol"}
	m, _ := value.(map[string]any)
	proto := text(m["protocol"])
	var port uint64
	switch proto {
	case "tcp", "udp":
		keys = append(keys, "port")
		var ok bool
		port, ok = integer(m["port"], 1, 65535)
		if !ok {
			return AccessFlow{}, ErrAccessQuery
		}
	case "echo":
	default:
		return AccessFlow{}, ErrAccessQuery
	}
	if _, ok := object(m, keys...); !ok {
		return AccessFlow{}, ErrAccessQuery
	}
	src, dst := text(m["source"]), text(m["destination"])
	a, e1 := netip.ParseAddr(src)
	b, e2 := netip.ParseAddr(dst)
	from, to := text(m["from"]), text(m["to"])
	if e1 != nil || e2 != nil || a.String() != src || b.String() != dst || a.Is4In6() || b.Is4In6() ||
		a.Zone() != "" || b.Zone() != "" || a.BitLen() != b.BitLen() || !identifier(from) || !identifier(to) || from == to {
		return AccessFlow{}, ErrAccessQuery
	}
	return AccessFlow{From: from, To: to, Source: a, Destination: b, Protocol: proto, Port: uint16(port)}, nil
}

// Check the queried path even when no rule covers it. The compiler only
// needs routes for selectors that survive lowering, not for arbitrary queries.
func (f *filterFacts) checkEndpoint(zoneID string, addr netip.Addr, w *prefixWork) error {
	z := f.byID[zoneID]
	if z == nil || !hasFamily(z.networks, addr.Is6()) || !hasFamily(z.addresses, addr.Is6()) ||
		w.contains(addr, f.exclusions) || z.transit && w.contains(addr, f.localProtect) ||
		!z.transit && !w.contains(addr, z.networks) {
		return refusedWork(w, ErrAccessPath)
	}
	return f.route([]netip.Prefix{hostPrefix(addr)}, z.iface, w)
}

// These fields come only from the compiler's bounded publication review.
// In particular, matching uses surviving prefixes, never the raw selectors.
type accessRow struct {
	Disposition string
	Intent      struct {
		ID, Action          string
		Service             string `json:"service_id"`
		Source, Destination struct {
			Zone string `json:"zone_id"`
		}
	}
	Service struct {
		Protocol  string
		Ports     []struct{ First, Last uint16 }
		ICMPTypes []int `json:"icmp_types"`
	}
	Sources      []netip.Prefix `json:"source_cidrs"`
	Destinations []netip.Prefix `json:"destination_cidrs"`
	Fragments    []struct {
		Source  netip.Prefix `json:"source_cidr"`
		ID      string       `json:"translation_id"`
		Address string       `json:"translated_address"`
	} `json:"source_nat_fragments"`
}

func (r *accessRow) matchesService(flow AccessFlow) bool {
	s := r.Service
	if flow.Protocol == "echo" {
		if len(s.ICMPTypes) != 1 {
			return false
		}
		return flow.Source.Is4() && s.Protocol == "icmp" && s.ICMPTypes[0] == 8 ||
			flow.Source.Is6() && s.Protocol == "icmp6" && s.ICMPTypes[0] == 128
	}
	if s.Protocol == flow.Protocol {
		for _, p := range s.Ports {
			if p.First <= flow.Port && flow.Port <= p.Last {
				return true
			}
		}
	}
	return false
}

// ReviewAccess never returns a partial decision on compiler or path refusal.
func ReviewAccess(c *Candidate, facts, request []byte) (*AccessReview, error) {
	flow, err := parseAccessFlow(request)
	if err != nil {
		return nil, err
	}
	preview, err := CompilePublications(c, facts)
	if err != nil {
		return nil, err
	}
	// Keep the compiler artifact immutable. Rebind with the same strict parser
	// and a separate bounded analysis budget for endpoint and match checks.
	model, _, err := changeDocument(c)
	if err != nil {
		return nil, err
	}
	w := &prefixWork{}
	f, _, err := parsePublicationFacts(model, facts, w)
	if err != nil {
		return nil, err
	}
	if err = f.checkEndpoint(flow.From, flow.Source, w); err != nil {
		return nil, err
	}
	if err = f.checkEndpoint(flow.To, flow.Destination, w); err != nil {
		return nil, err
	}
	var review struct {
		Policy string `json:"policy_revision"`
		Facts  string `json:"facts_revision"`
		Rules  []accessRow
		Gaps   []string `json:"coverage_gaps"`
	}
	if json.Unmarshal(preview.review, &review) != nil || review.Policy != c.Revision() ||
		review.Facts != filterHash("arxwall-publication-facts-v1\n", f.canonical) ||
		len(review.Rules) != len(model["rules"].([]any)) || len(review.Gaps) == 0 {
		return nil, ErrInput
	}
	result := &AccessReview{Flow: flow, PolicyRevision: review.Policy, FactsRevision: review.Facts, Gaps: review.Gaps}
	for i := range review.Rules {
		r := &review.Rules[i]
		switch r.Disposition {
		case "disabled", "empty":
			continue
		case "emitted":
		default:
			return nil, ErrInput
		}
		if r.Intent.Source.Zone != flow.From || r.Intent.Destination.Zone != flow.To || !r.matchesService(flow) ||
			!w.contains(flow.Source, r.Sources) || !w.contains(flow.Destination, r.Destinations) {
			continue
		}
		result.Matches = append(result.Matches, AccessMatch{Position: i + 1, ID: r.Intent.ID, Action: r.Intent.Action, Service: r.Intent.Service})
		// A later allow cannot grant source translation to the winning rule.
		if len(result.Matches) == 1 && r.Intent.Action == "allow" {
			found := false
			for _, frag := range r.Fragments {
				if !frag.Source.Contains(flow.Source) {
					continue
				}
				if found {
					return nil, ErrInput
				}
				found = true
				result.SourceNAT, result.TranslatedAddress = frag.ID, frag.Address
			}
			if !found {
				return nil, ErrInput
			}
		}
	}
	if w.err != nil {
		return nil, w.err
	}
	return result, nil
}
