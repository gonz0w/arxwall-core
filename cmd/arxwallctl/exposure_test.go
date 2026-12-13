// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestExposureWalkthrough(t *testing.T) {
	policy, facts := example(t, "published-web"), example(t, "declared-network")
	if !strings.Contains(runDraft(t, "", "--help"), "draft exposure") {
		t.Fatal("missing exposure help")
	}
	out := runDraft(t, policy+facts, "exposure")
	for _, want := range []string{
		"Static IPv4 port forwards (1)", "public-web", "tcp wan 198.51.100.1:8443 -> lan 192.0.2.20:443",
		"Allow rule published-web", "Sources after exclusions [203.0.113.0/25]", "directly routed", "Live reachability is unknown",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "203.0.113.128/25") {
		t.Fatal("protected source displayed as allowed")
	}
	for _, input := range []string{policy, facts + policy, policy + facts + "{}", policy + strings.Replace(facts, "{", `{"version":1,`, 1), policy + facts + strings.Repeat(" ", 65536)} {
		refusedExposure(t, input)
	}
}

func refusedExposure(t *testing.T, input string) {
	t.Helper()
	var out, diag bytes.Buffer
	if rc := draft([]string{"exposure"}, strings.NewReader(input), &out, &diag); rc != 1 || out.Len() != 0 || !strings.Contains(diag.String(), "Exposure unavailable") {
		t.Fatalf("expected unavailable with empty stdout, got exit %d, %d bytes, %q", rc, out.Len(), diag.String())
	}
}

// Compare the CLI against the independent F-P01/1 corpus, including collisions,
// partial overlaps, shared access rules, SNAT-only drafts and byte boundaries.
func TestExposurePublicationVectors(t *testing.T) {
	data, err := os.ReadFile("../../internal/policy/testdata/publication-independent.json")
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		ID       string
		Policy   string `json:"policy_json"`
		Facts    string `json:"facts_json"`
		Expected struct {
			Review string `json:"canonical_utf8"`
			Policy string `json:"policy_revision"`
			Facts  string `json:"facts_revision"`
		}
	}
	var cases struct{ Accepted, Refused []vector }
	if err := json.Unmarshal(data, &cases); err != nil || len(cases.Accepted) != 33 || len(cases.Refused) != 64 {
		t.Fatal("incomplete publication corpus", err)
	}
	for _, v := range cases.Refused {
		t.Run(v.ID, func(t *testing.T) { refusedExposure(t, v.Policy+v.Facts) })
	}
	for _, v := range cases.Accepted {
		t.Run(v.ID, func(t *testing.T) {
			out := runDraft(t, v.Policy+v.Facts, "exposure")
			var review struct {
				Gaps         []string `json:"coverage_gaps"`
				Translations []struct {
					Intent struct {
						ID, Kind, Protocol string
						Ingress            string `json:"ingress_zone_id"`
						Zone               string `json:"target_zone_id"`
						External           string `json:"external_address"`
						Port               int    `json:"external_port"`
						Target             string `json:"target_address"`
						To                 int    `json:"target_port"`
						Rule               string `json:"access_rule_id"`
					}
					Sources []string `json:"source_cidrs"`
				}
			}
			if err := json.Unmarshal([]byte(v.Expected.Review), &review); err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, tr := range review.Translations {
				m := tr.Intent
				if m.Kind != "publish-ipv4" {
					continue
				}
				count++
				row := fmt.Sprintf("\n%s  %s %s %s:%d -> %s %s:%d\n    Allow rule %s\n    Sources after exclusions [%s]\n",
					m.ID, m.Protocol, m.Ingress, m.External, m.Port, m.Zone, m.Target, m.To, m.Rule, strings.Join(tr.Sources, ", "))
				if strings.Count(out, row) != 1 {
					t.Fatalf("missing or mixed details for %q", m.ID)
				}
			}
			if strings.Count(out, "Allow rule ") != count {
				t.Fatal("wrong publication count")
			}
			for _, want := range append(review.Gaps, v.Expected.Policy, v.Expected.Facts, fmt.Sprintf("Static IPv4 port forwards (%d)", count)) {
				if !strings.Contains(out, want) {
					t.Fatalf("missing %q", want)
				}
			}
		})
	}
}
