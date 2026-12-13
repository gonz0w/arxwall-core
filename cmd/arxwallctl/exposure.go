// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gonz0w/arxwall-core/internal/policy"
)

type publicationTuple struct {
	Zone              string `json:"zone_id"`
	Address, Protocol string
	Port              int
}

// Read only the compiler's complete F-P01/1 review. Raw policy sources can
// include protected prefixes, and SNAT is never a port forward.
func exposureDraft(c *policy.Candidate, facts []byte) ([]byte, error) {
	preview, err := policy.CompilePublications(c, facts)
	if err != nil {
		switch err {
		case policy.ErrInput:
			return nil, fmt.Errorf("Exposure unavailable. Check the declared network facts and listener inventory")
		case policy.ErrUnsupported:
			return nil, fmt.Errorf("Exposure unavailable. Check the supported profile, listener conflicts, protected addresses and earlier overlapping rules")
		default:
			return nil, fmt.Errorf("Exposure unavailable. %w", err)
		}
	}
	var review struct {
		Policy       string   `json:"policy_revision"`
		Facts        string   `json:"facts_revision"`
		Gaps         []string `json:"coverage_gaps"`
		Translations []struct {
			Intent   struct{ ID, Kind string }
			Original publicationTuple `json:"original_tuple"`
			Target   publicationTuple `json:"translated_tuple"`
			Rule     string           `json:"access_rule_id"`
			Sources  []string         `json:"source_cidrs"`
		}
	}
	incomplete := fmt.Errorf("Exposure unavailable. Incomplete compiler review")
	if json.Unmarshal(preview.Canonical(), &review) != nil || review.Translations == nil || review.Policy != c.Revision() || review.Facts == "" || len(review.Gaps) == 0 {
		return nil, incomplete
	}
	var rows bytes.Buffer
	count := 0
	for _, tr := range review.Translations {
		if tr.Intent.Kind == "source-nat-ipv4" {
			continue
		}
		from, to := tr.Original, tr.Target
		if tr.Intent.Kind != "publish-ipv4" || tr.Intent.ID == "" || tr.Rule == "" || len(tr.Sources) == 0 ||
			from.Zone == "" || to.Zone == "" || from.Address == "" || to.Address == "" ||
			from.Port == 0 || to.Port == 0 || from.Protocol == "" || from.Protocol != to.Protocol {
			return nil, incomplete
		}
		count++
		fmt.Fprintf(&rows, "\n%s  %s %s %s:%d -> %s %s:%d\n", tr.Intent.ID, from.Protocol, from.Zone, from.Address, from.Port, to.Zone, to.Address, to.Port)
		fmt.Fprintf(&rows, "    Allow rule %s\n    Sources after exclusions [%s]\n", tr.Rule, strings.Join(tr.Sources, ", "))
	}
	var out bytes.Buffer
	fmt.Fprintf(&out, "Static IPv4 port forwards (%d)\nOffline preview from declared facts. Live reachability is unknown.\nPolicy %s\nFacts %s\n", count, review.Policy, review.Facts)
	out.Write(rows.Bytes())
	out.WriteString("\nScope and limitations\n")
	for _, gap := range review.Gaps {
		fmt.Fprintf(&out, "- %s\n", gap)
	}
	return out.Bytes(), nil
}
