// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

func accessDraft(c *policy.Candidate, extra []byte) ([]byte, error) {
	// Keep each document's exact byte budget. Whitespace separating the
	// facts from the request belongs to the facts.
	dec := json.NewDecoder(bytes.NewReader(extra))
	var facts, request json.RawMessage
	if dec.Decode(&facts) != nil || dec.Decode(&request) != nil {
		return nil, fmt.Errorf("Access unavailable. Supply declared network facts followed by one flow")
	}
	split := int(dec.InputOffset()) - len(request)
	r, err := policy.ReviewAccess(c, extra[:split], extra[split:])
	if err != nil {
		return nil, fmt.Errorf("Access unavailable. %w", err)
	}
	var out bytes.Buffer
	if len(r.Matches) == 0 {
		out.WriteString("DENY by default. No enabled rule matched.\n")
	}
	for i, m := range r.Matches {
		if i == 0 {
			fmt.Fprintf(&out, "%s by rule %d %s (service %s)\n", strings.ToUpper(m.Action), m.Position, m.ID, m.Service)
		} else {
			fmt.Fprintf(&out, "Later match %d %s (%s, service %s) skipped for this flow\n", m.Position, m.ID, m.Action, m.Service)
		}
	}
	f := r.Flow
	fmt.Fprintf(&out, "Fresh request after destination translation\n%s %s -> %s %s  %s", f.From, f.Source, f.To, f.Destination, f.Protocol)
	if f.Port != 0 {
		fmt.Fprintf(&out, " port %d", f.Port)
	}
	out.WriteByte('\n')
	if r.SourceNAT != "" {
		fmt.Fprintf(&out, "Source NAT %s -> %s\n", r.SourceNAT, r.TranslatedAddress)
	}
	fmt.Fprintf(&out, "Policy %s\nFacts %s\n", r.PolicyRevision, r.FactsRevision)
	out.WriteString("Offline only. Live reachability is unknown. Existing sessions and replies are outside this check.\n")
	for _, gap := range r.Gaps {
		fmt.Fprintf(&out, "- %s\n", gap)
	}
	return out.Bytes(), nil
}
