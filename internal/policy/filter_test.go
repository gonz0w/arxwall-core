// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
)

type filterVector struct {
	ID     string `json:"id"`
	Policy string `json:"policy_json"`
	Facts  string `json:"facts_json"`
	Error  string `json:"expected_error"`
	Expect struct {
		PF        string `json:"pf_utf8"`
		Canonical string `json:"canonical_utf8"`
		Hash      string `json:"pf_sha256"`
		Rules     int    `json:"native_rule_count"`
	} `json:"expected"`
}

func filterVectors(t testing.TB) (accepted, refused []filterVector) {
	t.Helper()
	b, e := os.ReadFile("testdata/filter-independent.json")
	if e != nil {
		t.Fatal(e)
	}
	var x struct{ Accepted, Refused []filterVector }
	if e = json.Unmarshal(b, &x); e != nil {
		t.Fatal(e)
	}
	if len(x.Accepted) != 24 || len(x.Refused) != 32 {
		t.Fatal("independent fixture unexpectedly incomplete")
	}
	return x.Accepted, x.Refused
}

func difference(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	start := max(0, i-30)
	return fmt.Sprintf("byte%d got%q want%q (length%d/%d)", i, a[start:min(len(a), i+80)], b[start:min(len(b), i+80)], len(a), len(b))
}

func TestIndependentFilterVectors(t *testing.T) {
	accepted, refused := filterVectors(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if e != nil {
				t.Fatal(e)
			}
			p, e := CompileFilter(c, []byte(v.Facts))
			if e != nil {
				t.Fatal(e)
			}
			if string(p.PF()) != v.Expect.PF {
				t.Fatal("PF literal mismatch:", difference(string(p.PF()), v.Expect.PF))
			}
			if string(p.Canonical()) != v.Expect.Canonical {
				t.Fatal("review literal mismatch:", difference(string(p.Canonical()), v.Expect.Canonical))
			}
			h := sha256.Sum256(p.PF())
			if "sha256:"+hex.EncodeToString(h[:]) != v.Expect.Hash {
				t.Fatal("independent raw artifact hash mismatch")
			}
			n := 0
			for _, line := range strings.Split(string(p.PF()), "\n") {
				if strings.HasPrefix(line, "pass ") || strings.HasPrefix(line, "block ") {
					n++
				}
			}
			if n != v.Expect.Rules {
				t.Fatal("complete native filter-rule count mismatch", n)
			}
			out := p.PF()
			out[0] = '!'
			out = p.Canonical()
			out[0] = '!'
			if string(p.PF()) != v.Expect.PF || string(p.Canonical()) != v.Expect.Canonical {
				t.Fatal("caller storage aliases preview")
			}
		})
	}
	classes := map[string]error{"ErrInput": ErrInput, "ErrUnsupported": ErrUnsupported, "ErrRoute": ErrRoute, "ErrBudget": ErrBudget}
	for _, v := range refused {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			var p *FilterPreview
			if e == nil {
				p, e = CompileFilter(c, []byte(v.Facts))
			}
			if e == nil || !errors.Is(e, classes[v.Error]) || p != nil {
				t.Fatal("wrong refusal or usable partial output", e, v.Error)
			}
		})
	}
}

func sizedFilter(t testing.TB, tail int) (*Candidate, []byte) {
	t.Helper()
	zones, interfaces, routes := []any{}, []any{}, []any{}
	for i, id := range []string{"lan", "dmz"} {
		net := fmt.Sprintf("10.%d.0.0/16", i)
		name := fmt.Sprintf("em%d", i)
		zones = append(zones, map[string]any{"id": id, "name": id, "scope": "local", "interfaces": []any{name}, "networks": []any{net}})
		interfaces = append(interfaces, map[string]any{"name": name, "index": i + 1, "addresses": []any{fmt.Sprintf("10.%d.0.1/16", i)}})
		routes = append(routes, map[string]any{"prefix": net, "interface": name})
	}
	endpoint := func(id string, second, n int) map[string]any {
		ps := []any{}
		for i := 1; i <= n; i++ {
			ps = append(ps, fmt.Sprintf("10.%d.%d.1/32", second, i))
		}
		return map[string]any{"zone_id": id, "cidrs": ps}
	}
	rules := []any{}
	for i, n := range []int{64, tail} {
		dst := endpoint("dmz", 1, 63)
		if i == 1 {
			dst["cidrs"] = []any{"10.1.64.1/32"}
		}
		rules = append(rules, map[string]any{"id": fmt.Sprintf("deny%d", i), "name": "Deny", "enabled": true, "action": "deny", "family": "ipv4", "source": endpoint("lan", 0, n), "destination": dst, "service_id": "tcp", "log": "none"})
	}
	model := map[string]any{"version": 1, "profile": "openbsd-7.9-routed-static-v1", "zones": zones, "services": []any{map[string]any{"id": "tcp", "name": "TCP", "protocol": "tcp", "ports": []any{map[string]any{"first": 443, "last": 443}}, "icmp_types": []any{}}}, "rules": rules, "translations": []any{}, "management_path": map[string]any{"zone_id": "lan", "family": "ipv4", "source_cidrs": []any{"10.0.0.2/32"}, "destination_address": "10.0.0.1", "destination_port": 443, "transport_profile": "fresh-authenticated-path-v1"}}
	b, e := json.Marshal(model)
	if e != nil {
		t.Fatal(e)
	}
	c, e := ParseCandidate(b)
	if e != nil {
		t.Fatal(e)
	}
	facts, e := json.Marshal(map[string]any{"version": 1, "profile": "declared-static-v1", "routing_domain": 0, "management_zone_id": "lan", "interfaces": interfaces, "routes": routes, "protected_prefixes": []any{}, "additional_gateway_addresses": []any{}})
	if e != nil {
		t.Fatal(e)
	}
	return c, facts
}

func TestFilterWholeProgramRuleBoundary(t *testing.T) {
	// Independently counted:10 fixed rules +64*63 scalar denies +54 denies.
	for _, n := range []int{54, 55} {
		c, f := sizedFilter(t, n)
		p, e := CompileFilter(c, f)
		if n == 55 {
			if p != nil || !errors.Is(e, ErrBudget) {
				t.Fatal("4097 rules produced partial/successful artifact", e)
			}
			continue
		}
		if e != nil {
			t.Fatal("4096 rule boundary refused", e)
		}
		if !bytes.Contains(p.Canonical(), []byte(`"native_rule_count":4096`)) {
			t.Fatal("exact rule cap was not fully emitted")
		}
	}
}

func TestFilterByteWorkAndPrefixBoundaries(t *testing.T) {
	for _, extra := range []int{0, 1} {
		p := &filterProgram{}
		p.line("#"+strings.Repeat("x", maxFilterBytes-2+extra), false)
		if (p.err == nil) != (extra == 0) || extra == 0 && p.body.Len() != maxFilterBytes {
			t.Fatal("aggregate artifact byte boundary", extra)
		}
	}
	w := &prefixWork{operations: maxFilterOperations - 1}
	if !w.step() || w.step() || !errors.Is(w.err, ErrBudget) {
		t.Fatal("global prefix/route work budget failed")
	}
	ps := make([]netip.Prefix, maxFilterPrefixes)
	w = &prefixWork{}
	ps = w.append(ps, netip.MustParsePrefix("192.0.2.1/32"))
	if ps != nil || !errors.Is(w.err, ErrBudget) {
		t.Fatal("intermediate prefix cap overflow")
	}
	// One sort comparison plus one containment comparison exceed the last
	// remaining operation. /0 avoids sibling-carry work, so an uncharged
	// sort would incorrectly succeed instead of failing for another reason.
	w = &prefixWork{operations: maxFilterOperations - 1}
	ps = w.normalize([]netip.Prefix{netip.MustParsePrefix("::/0"), netip.MustParsePrefix("::/0")})
	if ps != nil || !errors.Is(w.err, ErrBudget) {
		t.Fatal("prefix sorting escaped the shared exhausted budget")
	}
}

func TestFilterSurvivingPathCannotHideBehindEmptyPeer(t *testing.T) {
	a, _ := filterVectors(t)
	base := a[0]
	for _, empty := range []string{"source", "destination"} {
		policy := mutate(t, base.Policy, func(m map[string]any) {
			rule := m["rules"].([]any)[0].(map[string]any)
			address := "192.0.2.1/32"
			if empty == "destination" {
				address = "198.51.100.1/32"
			}
			rule[empty].(map[string]any)["cidrs"] = []any{address}
		})
		facts := mutate(t, base.Facts, func(m map[string]any) {
			prefix, iface := "203.0.113.0/25", "em1"
			if empty == "destination" {
				// Management192.0.2.10/31 remains on its valid route.
				prefix, iface = "192.0.2.128/25", "em0"
			}
			m["routes"] = append(m["routes"].([]any), map[string]any{"prefix": prefix, "interface": iface})
		})
		c, e := ParseCandidate(policy)
		if e != nil {
			t.Fatal(e)
		}
		if p, e := CompileFilter(c, facts); p != nil || !errors.Is(e, ErrRoute) {
			t.Fatal("empty peer concealed a wrong surviving route", empty, e)
		}
	}
}

func TestFilterDeterministicBudgetDecision(t *testing.T) {
	ps := []netip.Prefix{}
	for _, s := range []string{"192.0.2.1/32", "192.0.2.3/32", "192.0.2.5/32", "192.0.2.7/32", "192.0.2.9/32"} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	w := &prefixWork{}
	want := fmt.Sprint(w.normalize(ps))
	if w.err != nil || w.operations == 0 {
		t.Fatal("unavailable baseline")
	}
	steps := w.operations
	for range 128 {
		w = &prefixWork{operations: maxFilterOperations - steps}
		got := w.normalize(ps)
		if w.err != nil || w.operations != maxFilterOperations || fmt.Sprint(got) != want {
			t.Fatal("identical prefix input has a variable budget decision", w.err, w.operations)
		}
	}
	w = &prefixWork{operations: maxFilterOperations - steps + 1}
	if got := w.normalize(ps); got != nil || !errors.Is(w.err, ErrBudget) {
		t.Fatal("one operation beyond the deterministic boundary succeeded")
	}
}

func TestFilterArtifactByteCapBeforeRuleCap(t *testing.T) {
	// Twelve/fourteen rules each expand1*32*4*2=256 lines. Even fourteen
	// stay below4096 rules; long valid IPv6/ID/interface fields stress bytes.
	for _, count := range []int{12, 14} {
		c, _ := sizedFilter(t, 54)
		var m map[string]any
		if e := json.Unmarshal(c.Canonical(), &m); e != nil {
			t.Fatal(e)
		}
		zones, interfaces, routes := []any{}, []any{}, []any{}
		for i, id := range []string{"lan", "dmz"} {
			network := fmt.Sprintf("2001:db8:%d:%d::/64", 1111+i, 2222+i)
			address := fmt.Sprintf("2001:db8:%d:%d::1/64", 1111+i, 2222+i)
			name := fmt.Sprintf("em123456789012%d", i)
			zones = append(zones, map[string]any{"id": id, "name": id, "scope": "local", "interfaces": []any{name}, "networks": []any{network}})
			interfaces = append(interfaces, map[string]any{"name": name, "index": i + 1, "addresses": []any{address, fmt.Sprintf("fe80::%d/64", i+1)}})
			routes = append(routes, map[string]any{"prefix": network, "interface": name})
		}
		ports := []any{}
		for i := range 4 {
			ports = append(ports, map[string]any{"first": 20000 + 2*i, "last": 20000 + 2*i})
		}
		destinations := []any{}
		for i := range 32 {
			destinations = append(destinations, fmt.Sprintf("2001:db8:1112:2223:aaaa:bbbb:cccc:%x/128", 0x1001+2*i))
		}
		rules := []any{}
		for i := range count {
			rules = append(rules, map[string]any{"id": fmt.Sprintf("r%02d", i) + strings.Repeat("x", 29), "name": "Byte budget", "enabled": true, "action": "allow", "family": "ipv6", "source": map[string]any{"zone_id": "lan", "cidrs": []any{"2001:db8:1111:2222:aaaa:bbbb:cccc:1111/128"}}, "destination": map[string]any{"zone_id": "dmz", "cidrs": destinations}, "service_id": "tcp", "log": "none"})
		}
		m["zones"], m["rules"] = zones, rules
		m["services"] = []any{map[string]any{"id": "tcp", "name": "TCP", "protocol": "tcp", "ports": ports, "icmp_types": []any{}}}
		m["management_path"] = map[string]any{"zone_id": "lan", "family": "ipv6", "source_cidrs": []any{"2001:db8:1111:2222::2/128"}, "destination_address": "2001:db8:1111:2222::1", "destination_port": 443, "transport_profile": "fresh-authenticated-path-v1"}
		b, e := json.Marshal(m)
		if e != nil {
			t.Fatal(e)
		}
		c, e = ParseCandidate(b)
		if e != nil {
			t.Fatal(e)
		}
		f, e := json.Marshal(map[string]any{"version": 1, "profile": "declared-static-v1", "routing_domain": 0, "management_zone_id": "lan", "interfaces": interfaces, "routes": routes, "protected_prefixes": []any{}, "additional_gateway_addresses": []any{}})
		if e != nil {
			t.Fatal(e)
		}
		publication := func(c *Candidate, in []byte) (*FilterPreview, error) {
			var facts map[string]any
			if e := json.Unmarshal(in, &facts); e != nil {
				return nil, e
			}
			facts["profile"], facts["listeners"] = "declared-static-publication-v1", []any{}
			b, e := json.Marshal(facts)
			if e != nil {
				return nil, e
			}
			return CompilePublications(c, b)
		}
		for _, compile := range []func(*Candidate, []byte) (*FilterPreview, error){CompileFilter, CompileSourceNAT, publication} {
			p, e := compile(c, f)
			if count == 12 {
				if e != nil || len(p.PF()) > 1<<20 {
					t.Fatal("large under-budget program refused", e)
				}
			} else if !errors.Is(e, ErrBudget) || p != nil {
				t.Fatal("byte-heavy program passed or leaked partial output", e)
			}
		}
	}
}

func TestFilterImmutableConcurrentAndUnavailable(t *testing.T) {
	accepted, _ := filterVectors(t)
	v := accepted[0]
	c, e := ParseCandidate([]byte(v.Policy))
	if e != nil {
		t.Fatal(e)
	}
	original := c.Canonical()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 4 {
				p, e := CompileFilter(c, []byte(v.Facts))
				if e != nil || string(p.Canonical()) != v.Expect.Canonical {
					t.Error("concurrent immutable compilation", e)
				}
			}
		})
	}
	wg.Wait()
	if !bytes.Equal(original, c.Canonical()) {
		t.Fatal("compiler changed candidate identity")
	}
	for _, c := range []*Candidate{nil, {}} {
		if p, e := CompileFilter(c, []byte(v.Facts)); p != nil || !errors.Is(e, ErrInput) {
			t.Fatal("unavailable candidate accepted")
		}
	}
	if (*FilterPreview)(nil).PF() != nil || (&FilterPreview{}).Canonical() != nil {
		t.Fatal("unavailable preview exports bytes")
	}
}

func TestFilterRoutedExclusionAndNativeNameInvariants(t *testing.T) {
	accepted, _ := filterVectors(t)
	for _, v := range accepted {
		t.Run(v.ID, func(t *testing.T) {
			c, e := ParseCandidate([]byte(v.Policy))
			if e != nil {
				t.Fatal(e)
			}
			p, e := CompileFilter(c, []byte(v.Facts))
			if e != nil {
				t.Fatal(e)
			}
			var facts struct {
				Interfaces []struct{ Addresses []string }
				Extra      []string `json:"additional_gateway_addresses"`
			}
			if e := json.Unmarshal([]byte(v.Facts), &facts); e != nil {
				t.Fatal(e)
			}
			var excluded []netip.Prefix
			for _, s := range []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0/96", "fe80::/10", "fec0::/10", "ff00::/8"} {
				excluded = append(excluded, netip.MustParsePrefix(s))
			}
			for _, iface := range facts.Interfaces {
				for _, s := range iface.Addresses {
					a := netip.MustParsePrefix(s).Addr()
					excluded = append(excluded, netip.PrefixFrom(a, a.BitLen()))
				}
			}
			for _, s := range facts.Extra {
				a := netip.MustParseAddr(s)
				excluded = append(excluded, netip.PrefixFrom(a, a.BitLen()))
			}
			var report struct {
				Management struct {
					Source []string `json:"source_cidrs"`
				}
				Rules []struct {
					Source      []string `json:"source_cidrs"`
					Destination []string `json:"destination_cidrs"`
				}
			}
			if e := json.Unmarshal(p.Canonical(), &report); e != nil {
				t.Fatal(e)
			}
			all := append([]string{}, report.Management.Source...)
			for _, r := range report.Rules {
				all = append(all, r.Source...)
				all = append(all, r.Destination...)
			}
			for _, s := range all {
				prefix := netip.MustParsePrefix(s)
				for _, q := range excluded {
					if prefix.Overlaps(q) {
						t.Fatal("routed intent includes a gateway or excluded class", s, q)
					}
				}
			}
			for _, line := range strings.Split(string(p.PF()), "\n") {
				if strings.HasPrefix(line, "table <") {
					name, _, _ := strings.Cut(strings.TrimPrefix(line, "table <"), ">")
					if len(name) >= 32 {
						t.Fatal("table name exceeds native buffer", name)
					}
				}
				for _, word := range []string{" label ", " tag ", " tagged "} {
					_, after, ok := strings.Cut(line, word+`"`)
					if ok {
						name, _, _ := strings.Cut(after, `"`)
						if len(name) >= 64 {
							t.Fatal("native label/tag buffer exceeded", name)
						}
					}
				}
			}
		})
	}
}

func FuzzFilter(f *testing.F) {
	a, b := filterVectors(f)
	for _, v := range append(a, b...) {
		f.Add([]byte(v.Policy), []byte(v.Facts))
	}
	f.Fuzz(func(t *testing.T, policy, facts []byte) {
		c, e := ParseCandidate(policy)
		if e != nil {
			return
		}
		before := c.Canonical()
		p, e := CompileFilter(c, facts)
		if e != nil {
			if p != nil {
				t.Fatal("refusal exposes partial artifact")
			}
			return
		}
		if !bytes.Equal(before, c.Canonical()) || len(p.PF()) > maxFilterBytes || len(p.Canonical()) > maxFilterReviewBytes || !json.Valid(p.Canonical()) {
			t.Fatal("compiler bounds/immutability invariant")
		}
		q, e := CompileFilter(c, facts)
		if e != nil || !bytes.Equal(p.PF(), q.PF()) || !bytes.Equal(p.Canonical(), q.Canonical()) {
			t.Fatal("deterministic compilation invariant")
		}
	})
}
