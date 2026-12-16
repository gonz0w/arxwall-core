// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"

	"github.com/gonz0w/arxwall-console/internal/backend"
)

// The diff counts changed objects. The compiler report describes the entire
// candidate in evaluation order, including rules affected by service edits.
type reviewSummary struct {
	Version                              int
	Base                                 string `json:"base_revision"`
	Candidate                            string `json:"candidate_revision"`
	Rules, Services, Zones, Translations []json.RawMessage
	Path                                 json.RawMessage `json:"management_path"`
	Previous                             []string        `json:"-"`
	Exposure                             struct {
		Version    int
		Revision   string   `json:"policy_revision"`
		Digest     string   `json:"pf_sha256"`
		Gaps       []string `json:"coverage_gaps"`
		Management struct {
			Sources []string `json:"source_cidrs"`
		}
		Rules        []reviewRule
		Translations []reviewTranslation
	} `json:"-"`
}

type reviewRule struct {
	Intent struct {
		ID, Action, Family  string
		Enabled             *bool
		Service             string `json:"service_id"`
		Source, Destination struct {
			Zone string `json:"zone_id"`
		}
	}
	Service struct {
		ID, Protocol string
		Ports        []struct{ First, Last uint16 }
		Types        []uint8 `json:"icmp_types"`
	}
	Disposition  string
	Sources      []string `json:"source_cidrs"`
	Destinations []string `json:"destination_cidrs"`
}

type reviewTranslation struct {
	Disposition string
	Intent      struct {
		Kind, Protocol string
		Address        string `json:"external_address"`
		Port           uint16 `json:"external_port"`
		Target         string `json:"target_address"`
		TargetPort     uint16 `json:"target_port"`
		Source         string `json:"source_zone_id"`
		Egress         string `json:"egress_zone_id"`
		Translated     string `json:"translated_address"`
	}
}

func reviewNetworks(networks []string) bool {
	if networks == nil {
		return false
	}
	for _, s := range networks {
		if _, err := netip.ParsePrefix(s); err != nil {
			return false
		}
	}
	return true
}

func (r reviewRule) complete() bool {
	i, s := r.Intent, r.Service
	if i.ID == "" || i.Source.Zone == "" || i.Destination.Zone == "" || i.Service == "" || i.Service != s.ID ||
		(i.Action != "allow" && i.Action != "deny") || (i.Family != "ipv4" && i.Family != "ipv6") || !reviewNetworks(r.Sources) || !reviewNetworks(r.Destinations) ||
		i.Enabled == nil || *i.Enabled != (r.Disposition != "disabled") {
		return false
	}
	switch s.Protocol {
	case "tcp", "udp":
		if len(s.Ports) == 0 {
			return false
		}
		for _, p := range s.Ports {
			if p.First == 0 || p.Last < p.First {
				return false
			}
		}
	case "icmp", "icmp6":
		if len(s.Types) == 0 {
			return false
		}
	default:
		return false
	}
	switch r.Disposition {
	case "disabled":
		return len(r.Sources) == 0 && len(r.Destinations) == 0
	case "empty":
		return len(r.Sources) == 0 || len(r.Destinations) == 0
	case "emitted":
		return len(r.Sources) > 0 && len(r.Destinations) > 0
	}
	return false
}

func (t reviewTranslation) complete() bool {
	i := t.Intent
	switch i.Kind {
	case "publish-ipv4":
		return t.Disposition == "emitted" && (i.Protocol == "tcp" || i.Protocol == "udp") &&
			i.Address != "" && i.Port != 0 && i.Target != "" && i.TargetPort != 0
	case "source-nat-ipv4":
		return (t.Disposition == "emitted" || t.Disposition == "no_authorized_allow") &&
			i.Source != "" && i.Egress != "" && i.Translated != ""
	}
	return false
}

func summaryOf(r backend.ChangeResult) *reviewSummary {
	var s reviewSummary
	e := &s.Exposure
	if json.Unmarshal([]byte(r.Diff), &s) != nil || json.Unmarshal([]byte(r.Exposure), e) != nil ||
		s.Version != 1 || e.Version != 1 || s.Base != r.ConfirmedRevision || s.Candidate != r.CandidateRevision || e.Revision != s.Candidate ||
		s.Rules == nil || s.Services == nil || s.Zones == nil || s.Translations == nil ||
		len(e.Management.Sources) == 0 || !reviewNetworks(e.Management.Sources) || e.Rules == nil || e.Translations == nil || e.Gaps == nil {
		return nil
	}
	digest, ok := strings.CutPrefix(e.Digest, "sha256:")
	if b, err := hex.DecodeString(digest); !ok || err != nil || len(b) != sha256.Size || strings.Trim(digest, "0") == "" {
		return nil
	}
	// Explicit null means unchanged. A missing comparison cannot say that.
	if string(s.Path) != "null" {
		var change struct {
			Before, After struct {
				Sources []string `json:"source_cidrs"`
			}
		}
		if json.Unmarshal(s.Path, &change) != nil || len(change.Before.Sources) == 0 || len(change.After.Sources) == 0 ||
			!reviewNetworks(change.Before.Sources) || !reviewNetworks(change.After.Sources) {
			return nil
		}
		s.Previous = change.Before.Sources
	}
	for _, rule := range e.Rules {
		if !rule.complete() {
			return nil
		}
	}
	for _, translation := range e.Translations {
		if !translation.complete() {
			return nil
		}
	}
	return &s
}
