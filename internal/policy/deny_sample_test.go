// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type denySampleVector struct {
	publicationVector
	Selectors int  `json:"selector_count"`
	Legacy    bool `json:"legacy_bounded_refusal_with_valid_profile_facts"`
}

func denySampleVectors(t testing.TB) (accepted, refused []denySampleVector) {
	t.Helper()
	b, e := os.ReadFile("testdata/deny-sample-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Accepted, Refused []denySampleVector
		Branches          []json.RawMessage `json:"branch_reasoning"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Accepted) != 26 || len(v.Refused) != 12 || len(v.Branches) != 8 {
		t.Fatal("incomplete frozen deny-sample catalog")
	}
	return v.Accepted, v.Refused
}

func TestIndependentDenySampleLiterals(t *testing.T) {
	accepted, refused := denySampleVectors(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if e != nil {
				t.Fatal(e)
			}
			if string(c.Canonical()) != v.Expected.Candidate || c.Revision() != v.Expected.Revision {
				t.Fatal("independent policy identity mismatch")
			}
			before := c.Canonical()
			p, e := CompileDenySamples(c, []byte(v.Facts))
			if e != nil {
				t.Fatal(e)
			}
			if string(p.PF()) != v.Expected.PF {
				t.Fatal("PF literal mismatch:", difference(string(p.PF()), v.Expected.PF))
			}
			if string(p.Canonical()) != v.Expected.Review {
				t.Fatal("review literal mismatch:", difference(string(p.Canonical()), v.Expected.Review))
			}
			h := sha256.Sum256(p.PF())
			if "sha256:"+hex.EncodeToString(h[:]) != v.Expected.Hash || !bytes.Equal(before, c.Canonical()) {
				t.Fatal("artifact hash/input mutation")
			}
			assertDenySamplePairs(t, p, v.Selectors, v.Expected.Rules)
			assertDenySamplePreservesDecisions(t, c, []byte(v.Facts), p)
			if v.Legacy {
				assertLegacyDenySampleRefusal(t, c, []byte(v.Facts))
			}
		})
	}
	classes := map[string]error{"ErrInput": ErrInput, "ErrUnsupported": ErrUnsupported, "ErrRoute": ErrRoute, "ErrBudget": ErrBudget}
	for _, v := range refused {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if v.Stage == "parse" {
				if c != nil || !errors.Is(e, classes[v.Error]) {
					t.Fatal("wrong parse refusal", e)
				}
				return
			}
			if e != nil {
				t.Fatal("unexpected parser refusal", e)
			}
			if p, e := CompileDenySamples(c, []byte(v.Facts)); p != nil || !errors.Is(e, classes[v.Error]) {
				t.Fatal("wrong compiler refusal/partial output", e)
			}
		})
	}
}

func assertLegacyDenySampleRefusal(t testing.TB, c *Candidate, facts []byte) {
	t.Helper()
	if p, e := CompilePublications(c, facts); p != nil || !errors.Is(e, ErrUnsupported) {
		t.Fatal("publication compiler admitted bounded logging", e)
	}
	var oldFacts map[string]any
	if e := json.Unmarshal(facts, &oldFacts); e != nil {
		t.Fatal(e)
	}
	oldFacts["profile"] = "declared-static-v1"
	delete(oldFacts, "listeners")
	b, e := json.Marshal(oldFacts)
	if e != nil {
		t.Fatal(e)
	}
	for _, compile := range []func(*Candidate, []byte) (*FilterPreview, error){CompileFilter, CompileSourceNAT} {
		if p, e := compile(c, b); p != nil || !errors.Is(e, ErrUnsupported) {
			t.Fatal("older compiler admitted bounded logging", e)
		}
	}
}

func assertDenySamplePairs(t testing.TB, p *FilterPreview, count, rules int) {
	t.Helper()
	var r struct {
		Profile string `json:"compiler_profile"`
		Rules   int    `json:"native_rule_count"`
		Logging struct {
			Kind       string `json:"event_kind"`
			Sink       string `json:"sink"`
			Collector  string `json:"collector_status"`
			Count      int    `json:"native_selector_count"`
			Limit      int    `json:"native_selector_limit"`
			Threshold  struct{ Packets, Seconds int }
			Selections []struct {
				RuleID    string `json:"rule_id"`
				LogLabel  string `json:"log_label"`
				DenyLabel string `json:"deny_label"`
				LogIndex  int    `json:"native_rule_index"`
				DenyIndex int    `json:"deny_rule_index"`
			} `json:"selectors"`
		}
	}
	if e := json.Unmarshal(p.Canonical(), &r); e != nil {
		t.Fatal(e)
	}
	if r.Profile != denySampleProfile || r.Logging.Kind != "explicit-deny-match" || r.Logging.Sink != "pflog0" || r.Logging.Collector != "unavailable" || r.Logging.Limit != 32 || r.Logging.Count < 0 || r.Logging.Count > 32 || r.Logging.Threshold.Packets != 1 || r.Logging.Threshold.Seconds != 1 {
		t.Fatal("incorrect source profile or unsupported runtime claim")
	}
	lines := []string{}
	logged := 0
	for _, line := range strings.Split(string(p.PF()), "\n") {
		if strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") || strings.HasPrefix(line, "match ") {
			lines = append(lines, line)
		}
		if strings.Contains(line, " log ") {
			logged++
		}
	}
	if len(lines) != r.Rules || len(r.Logging.Selections) != r.Logging.Count || logged != r.Logging.Count || count >= 0 && count != r.Logging.Count || rules >= 0 && rules != r.Rules {
		t.Fatal("source rule/selector count mismatch")
	}
	last := -1
	for _, s := range r.Logging.Selections {
		if s.RuleID == "" || s.LogIndex <= last || s.LogIndex < 0 || s.DenyIndex != s.LogIndex+1 || s.DenyIndex >= len(lines) {
			t.Fatal("missing/out-of-order/nonadjacent selector")
		}
		last = s.LogIndex
		const prefix = "match in log (to pflog0) on "
		suffix := " max-pkt-rate 1/1 label " + strconv.Quote(s.LogLabel)
		line := lines[s.LogIndex]
		if !strings.HasPrefix(line, prefix) || !strings.HasSuffix(line, suffix) {
			t.Fatal("unexpected sampler action/options")
		}
		predicate := strings.TrimSuffix(strings.TrimPrefix(line, prefix), suffix)
		if lines[s.DenyIndex] != "block in quick on "+predicate+" label "+strconv.Quote(s.DenyLabel) {
			t.Fatal("sampler changed following deny predicate")
		}
	}
}

// This metamorphic regression is additional to the independently frozen bytes:
// removing sampler lines must leave every original access/translation decision.
func assertDenySamplePreservesDecisions(t testing.TB, c *Candidate, facts []byte, p *FilterPreview) {
	t.Helper()
	var model map[string]any
	if e := json.Unmarshal(c.Canonical(), &model); e != nil {
		t.Fatal(e)
	}
	for _, raw := range model["rules"].([]any) {
		raw.(map[string]any)["log"] = "none"
	}
	b, e := json.Marshal(model)
	if e != nil {
		t.Fatal(e)
	}
	plain, e := ParseCandidate(b)
	if e != nil {
		t.Fatal(e)
	}
	prior, e := CompilePublications(plain, facts)
	if e != nil {
		t.Fatal(e)
	}
	lines := strings.Split(string(p.PF()), "\n")
	kept := []string{"# Arxwall F-P01/1 declared-static publication preview"}
	for _, line := range lines[1:] {
		if !strings.HasPrefix(line, "match in log (to pflog0) on ") {
			kept = append(kept, line)
		}
	}
	if strings.Join(kept, "\n") != string(prior.PF()) {
		t.Fatal("sampler altered original access/translation program")
	}
}

func TestDenySamplesDetachedConcurrent(t *testing.T) {
	accepted, _ := denySampleVectors(t)
	v := accepted[4]
	c, e := ParseCandidate([]byte(v.Policy))
	if e != nil {
		t.Fatal(e)
	}
	p, e := CompileDenySamples(c, []byte(v.Facts))
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 16 {
				pf, review := p.PF(), p.Canonical()
				pf[0], review[0] = '!', '!'
				again, e := CompileDenySamples(c, []byte(v.Facts))
				if e != nil || string(p.PF()) != v.Expected.PF || string(p.Canonical()) != v.Expected.Review || string(again.PF()) != v.Expected.PF || string(again.Canonical()) != v.Expected.Review {
					t.Error("shared candidate/preview storage changed", e)
					return
				}
			}
		})
	}
	wg.Wait()
	for _, c := range []*Candidate{nil, {}} {
		if p, e := CompileDenySamples(c, nil); p != nil || !errors.Is(e, ErrInput) {
			t.Fatal("unavailable input became usable preview", e)
		}
	}
}

func TestDenySamplesWholeWorkAndPFByteBudgets(t *testing.T) {
	accepted, _ := denySampleVectors(t)
	found := false
	for _, v := range accepted {
		if v.ID != "mixed-snat-publication-sampler" {
			continue
		}
		found = true
		c, e := ParseCandidate([]byte(v.Policy))
		if e != nil {
			t.Fatal(e)
		}
		w := &prefixWork{}
		p, e := compilePolicyWithWork(c, []byte(v.Facts), denySampleMode, w)
		if e != nil {
			t.Fatal(e)
		}
		used := w.operations
		if used == 0 || used >= maxFilterOperations || v.Selectors == 0 {
			t.Fatal("missing shared work or sampler coverage")
		}
		for range 32 {
			quota := &prefixWork{operations: maxFilterOperations - used}
			again, e := compilePolicyWithWork(c, []byte(v.Facts), denySampleMode, quota)
			if e != nil || quota.operations != maxFilterOperations || !bytes.Equal(p.PF(), again.PF()) || !bytes.Equal(p.Canonical(), again.Canonical()) {
				t.Fatal("exact shared work budget changed output", e)
			}
			quota = &prefixWork{operations: maxFilterOperations - used + 1}
			if p, e := compilePolicyWithWork(c, []byte(v.Facts), denySampleMode, quota); p != nil || !errors.Is(e, ErrBudget) {
				t.Fatal("one-short work budget returned partial output", e)
			}
		}
	}
	if !found {
		t.Fatal("missing mixed sampled budget vector")
	}
	_, refused := publicationVectors(t)
	found = false
	for _, v := range refused {
		if v.ID != "pf-byte-cap-below-native-cap" {
			continue
		}
		found = true
		c, e := ParseCandidate([]byte(v.Policy))
		if e != nil {
			t.Fatal(e)
		}
		if p, e := CompileDenySamples(c, []byte(v.Facts)); p != nil || !errors.Is(e, ErrBudget) {
			t.Fatal("new profile escaped existing PF byte cap", e)
		}
	}
	if !found {
		t.Fatal("missing carried PF byte-cap vector")
	}
}

func FuzzDenySamples(f *testing.F) {
	accepted, refused := denySampleVectors(f)
	for _, v := range append(accepted, refused...) {
		f.Add([]byte(v.Policy), []byte(v.Facts))
	}
	f.Fuzz(func(t *testing.T, policy, facts []byte) {
		c, e := ParseCandidate(policy)
		if e != nil {
			return
		}
		before := c.Canonical()
		p, e := CompileDenySamples(c, facts)
		if e != nil {
			if p != nil {
				t.Fatal("partial preview on refusal")
			}
			return
		}
		if len(p.PF()) > maxFilterBytes || len(p.Canonical()) > maxFilterReviewBytes || !json.Valid(p.Canonical()) {
			t.Fatal("invalid/unbounded source output")
		}
		again, e := CompileDenySamples(c, facts)
		if e != nil || !bytes.Equal(before, c.Canonical()) || !bytes.Equal(p.PF(), again.PF()) || !bytes.Equal(p.Canonical(), again.Canonical()) {
			t.Fatal("input mutation/nondeterministic output", e)
		}
		assertDenySamplePairs(t, p, -1, -1)
	})
}
