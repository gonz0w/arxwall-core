// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type sourceNATExpected struct {
	Candidate string `json:"candidate_canonical_utf8"`
	Revision  string `json:"policy_revision"`
	PF        string `json:"pf_utf8"`
	Hash      string `json:"pf_sha256"`
	Review    string `json:"canonical_utf8"`
	Rules     int    `json:"native_rule_count"`
}

type sourceNATVector struct {
	ID          string             `json:"id"`
	Policy      string             `json:"policy_json"`
	Facts       string             `json:"facts_json"`
	Expected    sourceNATExpected  `json:"expected"`
	Filter      *sourceNATExpected `json:"filter_expected"`
	FilterError string             `json:"filter_expected_error"`
	Stage       string             `json:"expected_stage"`
	Error       string             `json:"expected_error"`
}

func sourceNATVectors(t testing.TB) (accepted, refused []sourceNATVector) {
	t.Helper()
	b, e := os.ReadFile("testdata/source-nat-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var v struct {
		Accepted, Refused []sourceNATVector
		Permissions       []json.RawMessage `json:"permission_oracles"`
		Tuples            []json.RawMessage `json:"tuple_reasoning"`
	}
	if e = json.Unmarshal(b, &v); e != nil {
		t.Fatal(e)
	}
	if len(v.Accepted) != 29 || len(v.Refused) != 41 || len(v.Permissions) != 29 || len(v.Tuples) != 7 {
		t.Fatal("independent source-NAT fixture incomplete")
	}
	return v.Accepted, v.Refused
}

func TestIndependentSourceNATLiterals(t *testing.T) {
	accepted, refused := sourceNATVectors(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if e != nil {
				t.Fatal(e)
			}
			if string(c.Canonical()) != v.Expected.Candidate || c.Revision() != v.Expected.Revision {
				t.Fatal("independent Candidate identity mismatch")
			}
			before := c.Canonical()
			p, e := CompileSourceNAT(c, []byte(v.Facts))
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
			if "sha256:"+hex.EncodeToString(h[:]) != v.Expected.Hash {
				t.Fatal("raw PF hash mismatch")
			}
			n := 0
			for _, line := range strings.Split(string(p.PF()), "\n") {
				if strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") {
					n++
				}
				if strings.HasPrefix(line, "match ") || strings.Contains(line, "nat-to") && (!strings.HasPrefix(line, "pass out quick ") || !strings.Contains(line, " tagged ") || !strings.Contains(line, " received-on ")) {
					t.Fatal("translation outside an authorized egress pass")
				}
			}
			if n != v.Expected.Rules || !bytes.Equal(before, c.Canonical()) {
				t.Fatal("rule count or immutable input mismatch")
			}
			filter, e := CompileFilter(c, []byte(v.Facts))
			if v.FilterError != "" {
				if !errors.Is(e, ErrUnsupported) || filter != nil {
					t.Fatal("old compiler silently omitted NAT", e)
				}
			} else if e != nil || v.Filter == nil || string(filter.PF()) != v.Filter.PF || string(filter.Canonical()) != v.Filter.Review {
				t.Fatal("F-L01 compatibility mismatch", e)
			}
			assertSourcePartition(t, p.Canonical())
		})
	}
	classes := map[string]error{"ErrInput": ErrInput, "ErrUnsupported": ErrUnsupported, "ErrRoute": ErrRoute, "ErrBudget": ErrBudget}
	for _, v := range refused {
		t.Run(v.ID, func(t *testing.T) {
			// Retain the original frozen F-S01 inputs. F-P01 now recognizes
			// this kind, so these two deliberately incomplete publication
			// objects are malformed supported shapes, not unknown effects.
			expected := classes[v.Error]
			if v.ID == "publication-kind" || v.ID == "mixed-unsupported" {
				expected = ErrInput
			}
			c, e := ParseCandidate([]byte(v.Policy))
			var p *FilterPreview
			if v.Stage == "parse" {
				if e == nil || c != nil || !errors.Is(e, expected) {
					t.Fatal("wrong parser refusal", e)
				}
				return
			}
			if e != nil {
				t.Fatal("unexpected parser refusal", e)
			}
			p, e = CompileSourceNAT(c, []byte(v.Facts))
			if e == nil || p != nil || !errors.Is(e, classes[v.Error]) {
				t.Fatal("wrong compiler refusal or usable partial output", e)
			}
		})
	}
}

// This independent cardinality/containment check does not use prefixWork or
// product normalization. Disjoint contained fragments with equal cardinality
// cover the original normalized source set exactly, in both address families.
func assertSourcePartition(t testing.TB, raw []byte) {
	t.Helper()
	var report struct {
		Rules []struct {
			Disposition string   `json:"disposition"`
			Sources     []string `json:"source_cidrs"`
			Intent      struct{ Action string }
			Fragments   []struct {
				Source  string `json:"source_cidr"`
				ID      string `json:"translation_id"`
				Address string `json:"translated_address"`
			} `json:"source_nat_fragments"`
		}
	}
	if e := json.Unmarshal(raw, &report); e != nil {
		t.Fatal(e)
	}
	cardinality := func(p netip.Prefix) *big.Int {
		return new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
	}
	for _, rule := range report.Rules {
		if rule.Disposition != "emitted" || rule.Intent.Action != "allow" {
			if len(rule.Fragments) != 0 {
				t.Fatal("inactive or deny rule has translation fragments")
			}
			continue
		}
		original, partitioned := new(big.Int), new(big.Int)
		for _, s := range rule.Sources {
			original.Add(original, cardinality(netip.MustParsePrefix(s)))
		}
		for i, f := range rule.Fragments {
			p := netip.MustParsePrefix(f.Source)
			contained := false
			for _, s := range rule.Sources {
				q := netip.MustParsePrefix(s)
				contained = contained || q.Bits() <= p.Bits() && q.Contains(p.Addr())
			}
			if !contained || (f.ID == "") != (f.Address == "") {
				t.Fatal("fragment widens access or has partial translation identity")
			}
			for _, other := range rule.Fragments[:i] {
				if p.Overlaps(netip.MustParsePrefix(other.Source)) {
					t.Fatal("overlapping source fragments")
				}
			}
			partitioned.Add(partitioned, cardinality(p))
		}
		if original.Cmp(partitioned) != 0 {
			t.Fatal("source partition omits or duplicates permitted addresses")
		}
	}
}

func TestSourceNATWorkAndFragmentLimits(t *testing.T) {
	ps := []netip.Prefix{}
	for i := 0; i < 4097; i++ {
		ps = append(ps, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 1}), 32))
	}
	if out, e := partitionSourceNAT(ps[:4096], "lan", "wan", "tcp", nil, &prefixWork{}); e != nil || len(out) != 4096 {
		t.Fatal("exact fragment cap refused", e)
	}
	if out, e := partitionSourceNAT(ps, "lan", "wan", "tcp", nil, &prefixWork{}); !errors.Is(e, ErrBudget) || out != nil {
		t.Fatal("fragment cap+1 produced output", e)
	}
	bindings := []*sourceNATBinding{{source: "lan", egress: "wan", prefixes: ps[:1], address: "198.51.100.1"}}
	w := &prefixWork{}
	want, e := partitionSourceNAT(ps[:5], "lan", "wan", "tcp", bindings, w)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 128; i++ {
		quota := &prefixWork{operations: maxFilterOperations - w.operations}
		out, e := partitionSourceNAT(ps[:5], "lan", "wan", "tcp", bindings, quota)
		if e != nil || !reflect.DeepEqual(out, want) || quota.operations != maxFilterOperations {
			t.Fatal("identical exact-budget partition changed", e)
		}
	}
	quota := &prefixWork{operations: maxFilterOperations - w.operations + 1}
	if out, e := partitionSourceNAT(ps[:5], "lan", "wan", "tcp", bindings, quota); !errors.Is(e, ErrBudget) || out != nil {
		t.Fatal("exhausted shared work returned a partition", e)
	}
}

func TestSourceNATImmutableConcurrentAndUnavailable(t *testing.T) {
	accepted, _ := sourceNATVectors(t)
	v := accepted[1]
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
				p, e := CompileSourceNAT(c, []byte(v.Facts))
				if e != nil || string(p.PF()) != v.Expected.PF || string(p.Canonical()) != v.Expected.Review {
					t.Error("concurrent compilation changed", e)
					return
				}
				a, b := p.PF(), p.Canonical()
				a[0], b[0] = '!', '!'
				if string(p.PF()) != v.Expected.PF || string(p.Canonical()) != v.Expected.Review {
					t.Error("caller storage aliases output")
				}
			}
		}()
	}
	workers.Wait()
	for _, c := range []*Candidate{nil, {}} {
		if p, e := CompileSourceNAT(c, []byte(v.Facts)); !errors.Is(e, ErrInput) || p != nil {
			t.Fatal("unavailable Candidate produced output", e)
		}
	}
}

func FuzzSourceNAT(f *testing.F) {
	accepted, refused := sourceNATVectors(f)
	for _, v := range append(accepted, refused...) {
		f.Add([]byte(v.Policy), []byte(v.Facts))
	}
	f.Fuzz(func(t *testing.T, policy, facts []byte) {
		c, e := ParseCandidate(policy)
		if e != nil {
			return
		}
		before := c.Canonical()
		p, e := CompileSourceNAT(c, facts)
		if e != nil {
			if p != nil {
				t.Fatal("refusal returned usable partial output")
			}
			return
		}
		again, e := CompileSourceNAT(c, facts)
		if e != nil || !bytes.Equal(before, c.Canonical()) || !bytes.Equal(p.PF(), again.PF()) || !bytes.Equal(p.Canonical(), again.Canonical()) {
			t.Fatal("source compiler changed input or repeated output", e)
		}
	})
}
