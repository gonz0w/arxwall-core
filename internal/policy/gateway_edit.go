// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"errors"
	"net/netip"

	"github.com/gonz0w/arxwall-core/internal/gateway"
)

// GatewayDraft extracts only the service input from a detached policy.
func (c *Candidate) GatewayDraft() ([]byte, error) {
	doc, _, err := changeDocument(c)
	if err != nil {
		return nil, err
	}
	if !servicePolicy(doc) {
		return nil, ErrUnsupported
	}
	return canonical(doc["gateway_services"]), nil
}

// ReplaceGatewayServices keeps the existing policy and network assignments.
// Validate the whole replacement instead of merging a partial set of fields.
func (c *Candidate) ReplaceGatewayServices(raw []byte) (*Candidate, error) {
	return c.replaceGateway(raw, false)
}

// ReplaceStaticGateway permits changes to the three host numbers and the
// next hop only for a policy already under static network management.
func (c *Candidate) ReplaceStaticGateway(raw []byte) (*Candidate, error) {
	return c.replaceGateway(raw, true)
}

func (c *Candidate) replaceGateway(raw []byte, static bool) (*Candidate, error) {
	doc, _, err := changeDocument(c)
	if err != nil {
		return nil, err
	}
	if !servicePolicy(doc) || static && text(doc["profile"]) != managedProfile {
		return nil, ErrUnsupported
	}
	report, err := gateway.Review(raw)
	if err != nil {
		return nil, err
	}
	if len(report.Errors) != 0 {
		return nil, gateway.ErrInvalid
	}
	current := doc["gateway_services"].(map[string]any)
	for key, value := range report.Draft {
		if current[key] == value {
			continue
		}
		switch key {
		case "lease", "lan_pool", "lan_fixed", "dmz_pool", "dmz_fixed", "dns", "forwarders":
			// Both commands accept DHCP and DNS settings.
		case "wan_addr", "lan_addr", "dmz_addr", "next_hop":
			if !static {
				return nil, errors.New("gateway-replace accepts only DHCP and DNS edits")
			}
			if key != "next_hop" {
				old, e1 := netip.ParsePrefix(text(current[key]))
				next, e2 := netip.ParsePrefix(value)
				if e1 != nil || e2 != nil || old.Masked() != next.Masked() {
					return nil, errors.New("keep each static gateway address within its original subnet and prefix length")
				}
			}
		default:
			return nil, errors.New("start from draft gateway-export and preserve interfaces, routing mode, delegation and access settings")
		}
		current[key] = value
	}
	return ParseCandidate(canonical(doc))
}
