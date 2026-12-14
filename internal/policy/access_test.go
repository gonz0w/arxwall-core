// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestAccessDeclaredPaths(t *testing.T) {
	accepted, refused := publicationVectors(t)
	cases := map[string]publicationVector{}
	for _, v := range accepted {
		cases[v.ID] = v
	}
	const v4 = `{"from":"wan","source":"203.0.113.10","to":"lan","destination":"192.0.2.20","protocol":"tcp","port":443}`
	const v6 = `{"from":"wan","source":"2001:db8:3::10","to":"lan","destination":"2001:db8:1::20","protocol":"tcp","port":443}`
	const outbound = `{"from":"lan","source":"192.0.2.150","to":"wan","destination":"198.18.10.10","protocol":"tcp","port":443}`
	const backend = "published-web"
	check := func(v publicationVector, query, winner, action, nat string) *AccessReview {
		t.Helper()
		c, e := ParseCandidate([]byte(v.Policy))
		if e != nil {
			t.Fatal(e)
		}
		r, e := ReviewAccess(c, []byte(v.Facts), []byte(query))
		if e != nil {
			t.Fatalf("%s %s: %v", v.ID, query, e)
		}
		if r.PolicyRevision != c.Revision() || len(r.Gaps) == 0 || r.SourceNAT != nat ||
			(nat == "" && r.TranslatedAddress != "") || (nat != "" && r.TranslatedAddress != "198.51.100.1") {
			t.Fatalf("wrong binding %+v", r)
		}
		if winner == "" {
			if len(r.Matches) != 0 {
				t.Fatalf("expected default deny, got %+v", r.Matches)
			}
		} else if len(r.Matches) == 0 || r.Matches[0].ID != winner || r.Matches[0].Action != action {
			t.Fatalf("wrong winner %+v", r.Matches)
		}
		return r
	}
	dual := cases["independent-ipv6"]
	check(dual, v4, backend, "allow", "")
	check(dual, v6, "independent-v6", "allow", "")
	check(dual, strings.Replace(v6, "::10", "::11", 1), "", "", "")
	check(dual, strings.Replace(v4, "443", "8443", 1), "", "", "")
	check(dual, strings.Replace(v4, ".20", ".21", 1), "", "", "")
	check(cases["earlier-disabled-overlap"], v4, backend, "allow", "")
	if r := check(cases["later-deny-stays-later"], v4, backend, "allow", ""); len(r.Matches) != 2 || r.Matches[1].Action != "deny" {
		t.Fatal(r.Matches)
	}
	mixed := cases["mixed-publication-and-snat"]
	check(mixed, outbound, "outbound", "allow", "outbound")
	check(mixed, strings.Replace(outbound, "443", "80", 1), "", "", "")
	check(mixed, v4, backend, "allow", "")
	mixed.Policy = string(mutate(t, mixed.Policy, func(m map[string]any) {
		m["translations"].([]any)[1].(map[string]any)["source_cidrs"] = []string{"192.0.2.192/26"}
	}))
	check(mixed, outbound, "outbound", "allow", "")
	check(mixed, strings.Replace(outbound, ".150", ".199", 1), "outbound", "allow", "outbound")
	mixed.Policy = string(mutate(t, mixed.Policy, func(m map[string]any) {
		rules := m["rules"].([]any)
		r := rules[1].(map[string]any)
		stop := map[string]any{
			"id": "stop", "name": "Stop", "action": "deny", "enabled": true, "log": "none",
			"source": r["source"], "destination": r["destination"], "service_id": "web", "family": "ipv4",
		}
		m["rules"] = append([]any{stop}, rules...)
	}))
	check(mixed, strings.Replace(outbound, ".150", ".199", 1), "stop", "deny", "")

	// Use an independent request for echo in each family. TCP on the same
	// endpoint must never match the echo-only selector.
	for _, tc := range []struct {
		query, proto string
		typ, index   int
	}{
		{v4, "icmp", 8, 0}, {v6, "icmp6", 128, 1},
	} {
		echo := dual
		echo.Policy = string(mutate(t, dual.Policy, func(m map[string]any) {
			m["translations"] = []any{}
			r := m["rules"].([]any)[tc.index].(map[string]any)
			r["id"] = "ping"
			m["rules"] = []any{r}
			s := m["services"].([]any)[0].(map[string]any)
			s["protocol"], s["ports"], s["icmp_types"] = tc.proto, []any{}, []int{tc.typ}
		}))
		check(echo, strings.Replace(tc.query, `"tcp","port":443`, `"echo"`, 1), "ping", "allow", "")
		check(echo, tc.query, "", "", "")
	}
	udp := dual
	udp.Policy = string(mutate(t, dual.Policy, func(m map[string]any) {
		m["translations"] = []any{}
		s := m["services"].([]any)[0].(map[string]any)
		s["protocol"] = "udp"
		s["ports"] = []map[string]int{
			{"first": 1, "last": 2}, {"first": 100, "last": 105}, {"first": 65535, "last": 65535},
		}
	}))
	for _, port := range []int{1, 2, 3, 99, 100, 104, 105, 106, 65534, 65535} {
		winner, action := "", ""
		if port <= 2 || port >= 100 && port <= 105 || port == 65535 {
			winner, action = backend, "allow"
		}
		check(udp, strings.Replace(v4, `"tcp","port":443`, fmt.Sprintf(`"udp","port":%d`, port), 1), winner, action, "")
	}
	c, err := ParseCandidate([]byte(dual.Policy))
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		strings.Replace(v4, "203.0.113.10", "203.0.113.200", 1),
		strings.Replace(v4, "203.0.113.10", "192.0.2.30", 1),
		strings.Replace(v4, "192.0.2.20", "192.0.2.254", 1),
		strings.Replace(v6, "2001:db8:3::10", "fe80::2", 1),
		strings.Replace(v6, "2001:db8:3::10", "2001:db8:feed::1", 1),
	} {
		if got, e := ReviewAccess(c, []byte(dual.Facts), []byte(q)); !errors.Is(e, ErrAccessPath) || got != nil {
			t.Fatalf("%s: %v %v", q, got, e)
		}
	}
	for _, v := range refused {
		candidate, e := ParseCandidate([]byte(v.Policy))
		if e != nil {
			continue
		}
		if got, e := ReviewAccess(candidate, []byte(v.Facts), []byte(v4)); e == nil || got != nil {
			t.Fatalf("compiler refusal %s produced a verdict", v.ID)
		}
	}
	first := check(dual, v6, "independent-v6", "allow", "")
	again := check(dual, v6, "independent-v6", "allow", "")
	if !reflect.DeepEqual(first, again) {
		t.Fatal("unstable access review")
	}
}
