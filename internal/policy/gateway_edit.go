// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"errors"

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
	doc, _, err := changeDocument(c)
	if err != nil {
		return nil, err
	}
	if !servicePolicy(doc) {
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
		switch key {
		case "lease", "lan_pool", "lan_fixed", "dmz_pool", "dmz_fixed", "dns", "forwarders":
			current[key] = value
		default:
			if current[key] != value {
				return nil, errors.New("only DHCP and DNS edits are supported here. Start from draft gateway-export and preserve all other settings")
			}
		}
	}
	return ParseCandidate(canonical(doc))
}
