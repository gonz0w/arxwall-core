// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
)

type publicationVector struct {
	ID          string            `json:"id"`
	Policy      string            `json:"policy_json"`
	Facts       string            `json:"facts_json"`
	Expected    sourceNATExpected `json:"expected"`
	Stage       string            `json:"expected_stage"`
	Error       string            `json:"expected_error"`
	LegacyFacts string            `json:"legacy_refusal_facts_json"`
}

func publicationVectors(t testing.TB) (accepted, refused []publicationVector) {
	t.Helper()
	b, e := os.ReadFile("testdata/publication-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Accepted, Refused []publicationVector
		Permissions       []json.RawMessage `json:"permission_oracles"`
		Tuples            []json.RawMessage `json:"tuple_reasoning"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Accepted) != 33 || len(v.Refused) != 64 || len(v.Permissions) != 33 || len(v.Tuples) != 10 {
		t.Fatal("incomplete frozen publication fixture")
	}
	return v.Accepted, v.Refused
}

func TestIndependentPublicationLiterals(t *testing.T) {
	accepted, refused := publicationVectors(t)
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
			p, e := CompilePublications(c, []byte(v.Facts))
			if e != nil {
				t.Fatal(e)
			}
			if string(p.PF()) != v.Expected.PF {
				t.Fatal("PF literal mismatch:", difference(string(p.PF()), v.Expected.PF))
			}
			if string(p.Canonical()) != v.Expected.Review {
				t.Fatal("review literal mismatch:", difference(string(p.Canonical()), v.Expected.Review))
			}
			if len(p.PF()) > maxFilterBytes || len(p.Canonical()) > maxFilterReviewBytes || !json.Valid(p.Canonical()) {
				t.Fatal("unbounded or invalid review")
			}
			h := sha256.Sum256(p.PF())
			if "sha256:"+hex.EncodeToString(h[:]) != v.Expected.Hash {
				t.Fatal("PF hash mismatch")
			}
			n := 0
			for _, line := range strings.Split(string(p.PF()), "\n") {
				if strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") || strings.HasPrefix(line, "match ") {
					n++
				}
			}
			if n != v.Expected.Rules || !bytes.Equal(before, c.Canonical()) {
				t.Fatal("rule count/input mutation")
			}
			if v.LegacyFacts != "" {
				for _, compile := range []func(*Candidate, []byte) (*FilterPreview, error){CompileFilter, CompileSourceNAT} {
					if old, e := compile(c, []byte(v.LegacyFacts)); old != nil || !errors.Is(e, ErrUnsupported) {
						t.Fatal("older compiler reached facts/dropped publication", e)
					}
				}
			}
			assertPublicationAddsNoAccess(t, v, p)
		})
	}
	classes := map[string]error{"ErrInput": ErrInput, "ErrUnsupported": ErrUnsupported, "ErrRoute": ErrRoute, "ErrBudget": ErrBudget}
	for _, v := range refused {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if v.Stage == "parse" {
				if c != nil || !errors.Is(e, classes[v.Error]) {
					t.Fatal("wrong parser refusal", e)
				}
				return
			}
			if e != nil {
				t.Fatal("unexpected parse refusal", e)
			}
			if p, e := CompilePublications(c, []byte(v.Facts)); p != nil || !errors.Is(e, classes[v.Error]) {
				t.Fatal("wrong compilation refusal/partial output", e)
			}
		})
	}
}

// Remove only mapping intent/facts and compare every ordinary PF line. Together
// with independent exact literals, this detects accidental new/reordered access,
// including direct-target ACLs and multiple mappings linked to one allow.
func assertPublicationAddsNoAccess(t *testing.T, v publicationVector, p *FilterPreview) {
	t.Helper()
	var model, facts map[string]any
	if e := json.Unmarshal([]byte(v.Policy), &model); e != nil {
		t.Fatal(e)
	}
	if e := json.Unmarshal([]byte(v.Facts), &facts); e != nil {
		t.Fatal(e)
	}
	ts := []any{}
	for _, raw := range model["translations"].([]any) {
		if raw.(map[string]any)["kind"] != "publish-ipv4" {
			ts = append(ts, raw)
		}
	}
	model["translations"] = ts
	delete(facts, "listeners")
	facts["profile"] = "declared-static-v1"
	cb, _ := json.Marshal(model)
	fb, _ := json.Marshal(facts)
	c, e := ParseCandidate(cb)
	if e != nil {
		t.Fatal(e)
	}
	base, e := CompileSourceNAT(c, fb)
	if e != nil {
		t.Fatal(e)
	}
	ordinary := func(raw []byte) string {
		lines := strings.Split(string(raw), "\n")
		out := []string{}
		for _, line := range lines[1:] {
			if !strings.HasPrefix(line, "match ") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	if ordinary(p.PF()) != ordinary(base.PF()) {
		t.Fatal("publication changed ordinary access/SNAT rules")
	}
}

func TestPublicationSharedWholeCompilerBudget(t *testing.T) {
	accepted, _ := publicationVectors(t)
	v := accepted[0]
	c, e := ParseCandidate([]byte(v.Policy))
	if e != nil {
		t.Fatal(e)
	}
	w := &prefixWork{}
	p, e := compilePolicyWithWork(c, []byte(v.Facts), publicationMode, w)
	if e != nil {
		t.Fatal(e)
	}
	used := w.operations
	if used == 0 || used >= maxFilterOperations {
		t.Fatal("missing bounded work observation")
	}
	for i := 0; i < 32; i++ {
		quota := &prefixWork{operations: maxFilterOperations - used}
		again, e := compilePolicyWithWork(c, []byte(v.Facts), publicationMode, quota)
		if e != nil || quota.operations != maxFilterOperations || !bytes.Equal(p.PF(), again.PF()) || !bytes.Equal(p.Canonical(), again.Canonical()) {
			t.Fatal("exact charged budget replay changed", e)
		}
		quota = &prefixWork{operations: maxFilterOperations - used + 1}
		if out, e := compilePolicyWithWork(c, []byte(v.Facts), publicationMode, quota); out != nil || !errors.Is(e, ErrBudget) {
			t.Fatal("one-short budget returned usable output", e)
		}
	}
}

func TestPublicationDeclaredManagementCollision(t *testing.T) {
	accepted, _ := publicationVectors(t)
	v := accepted[0]
	c, e := ParseCandidate([]byte(v.Policy))
	if e != nil {
		t.Fatal(e)
	}
	x, e := decode(c.Canonical(), 256*1024)
	if e != nil {
		t.Fatal(e)
	}
	model := x.(map[string]any)
	w := &prefixWork{}
	facts, info, e := parsePublicationFacts(model, []byte(v.Facts), w)
	if e != nil {
		t.Fatal(e)
	}
	publication := model["translations"].([]any)[0].(map[string]any)
	mgmt := model["management_path"].(map[string]any)
	// Current full-profile zone/ownership checks reject this context earlier.
	// The pure binder independently retains the management conflict defense.
	mgmt["destination_address"], mgmt["destination_port"] = publication["external_address"], publication["external_port"]
	if out, e := bindPublications(model, facts, info, w); out != nil || !errors.Is(e, ErrUnsupported) {
		t.Fatal("publication stole management tuple", e)
	}
}

func TestPublicationIndependentPrefixBoundaries(t *testing.T) {
	b, e := os.ReadFile("testdata/publication-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var root struct {
		Cases []struct {
			ID       string
			Prefixes []string
			Count    int    `json:"expected_count"`
			Error    string `json:"expected_error"`
		} `json:"prefix_boundaries"`
	}
	if e = json.Unmarshal(b, &root); e != nil {
		t.Fatal(e)
	}
	if len(root.Cases) != 2 {
		t.Fatal("missing prefix boundary fixtures")
	}
	for _, v := range root.Cases {
		t.Run(v.ID, func(t *testing.T) {
			ps := []netip.Prefix{}
			for _, s := range v.Prefixes {
				ps = append(ps, netip.MustParsePrefix(s))
			}
			w := &prefixWork{}
			out := w.normalize(ps)
			if len(out) != v.Count || (v.Error == "ErrBudget" && !errors.Is(w.err, ErrBudget)) || (v.Error == "" && w.err != nil) {
				t.Fatal("prefix bound mismatch", w.err)
			}
		})
	}
}

func TestPublicationImmutableConcurrentAndUnavailable(t *testing.T) {
	accepted, _ := publicationVectors(t)
	v := accepted[0]
	c, e := ParseCandidate([]byte(v.Policy))
	if e != nil {
		t.Fatal(e)
	}
	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for j := 0; j < 4; j++ {
				p, e := CompilePublications(c, []byte(v.Facts))
				if e != nil || string(p.PF()) != v.Expected.PF || string(p.Canonical()) != v.Expected.Review {
					t.Error("concurrent replay changed", e)
					return
				}
				a, b := p.PF(), p.Canonical()
				a[0], b[0] = '!', '!'
				if string(p.PF()) != v.Expected.PF || string(p.Canonical()) != v.Expected.Review {
					t.Error("mutable output alias")
				}
			}
		}()
	}
	workers.Wait()
	for _, c := range []*Candidate{nil, {}} {
		if p, e := CompilePublications(c, []byte(v.Facts)); p != nil || !errors.Is(e, ErrInput) {
			t.Fatal("unavailable candidate returned output", e)
		}
	}
}

func FuzzPublications(f *testing.F) {
	accepted, refused := publicationVectors(f)
	for _, v := range append(accepted, refused...) {
		f.Add([]byte(v.Policy), []byte(v.Facts))
	}
	f.Fuzz(func(t *testing.T, policy, facts []byte) {
		c, e := ParseCandidate(policy)
		if e != nil {
			return
		}
		before := c.Canonical()
		p, e := CompilePublications(c, facts)
		if e != nil {
			if p != nil {
				t.Fatal("partial output on refusal")
			}
			return
		}
		if len(p.PF()) > maxFilterBytes || len(p.Canonical()) > maxFilterReviewBytes || !json.Valid(p.Canonical()) {
			t.Fatal("invalid/unbounded compiler output")
		}
		again, e := CompilePublications(c, facts)
		if e != nil || !bytes.Equal(before, c.Canonical()) || !bytes.Equal(p.PF(), again.PF()) || !bytes.Equal(p.Canonical(), again.Canonical()) {
			t.Fatal("compiler changed input/repeated output", e)
		}
	})
}
