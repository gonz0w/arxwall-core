// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func serviceCandidate(t *testing.T) ([]byte, []byte, []byte) {
	t.Helper()
	raw, e := os.ReadFile("../../tools/installed-gateway/policy.json")
	if e != nil {
		t.Fatal(e)
	}
	_, protected, snapshot, _ := observedFixture(t)
	var s map[string]any
	if err := json.Unmarshal(snapshot, &s); err != nil {
		t.Fatal(err)
	}
	for i, port := range []string{"em2", "em3"} {
		addr := [][]string{{"192.168.51.1/24", "2001:db8:48::1/64", "fe80::3/64"}, {"192.168.60.1/24", "2001:db8:48:1::1/64", "fe80::4/64"}}[i]
		s["interfaces"] = append(s["interfaces"].([]any), map[string]any{"name": port, "index": 4 + i, "flags": 3, "xflags": 0, "mtu": 1500, "addresses": addr})
		for _, p := range [][]string{{"192.168.51.0/24", "2001:db8:48::/64"}, {"192.168.60.0/24", "2001:db8:48:1::/64"}}[i] {
			s["routes"] = append(s["routes"].([]any), map[string]any{"prefix": p, "interface": port, "flags": 8388609, "priority": 4, "gateway": "", "expires": 0, "mtu": 0})
		}
	}
	b, _ := json.Marshal(s)
	return raw, protected, b
}

func TestExplicitGatewayPolicy(t *testing.T) {
	raw, protected, snapshot := serviceCandidate(t)
	c, e := ParseCandidate(raw)
	if e != nil {
		t.Fatal(e)
	}
	facts, e := FactsFromObserved(c, protected, snapshot)
	if e != nil {
		t.Fatal(e)
	}
	out, e := CompilePublications(c, facts)
	if e != nil {
		t.Fatal(e)
	}
	pf := string(out.PF())
	if strings.Count(pf, "icmp6-type 134 ") != 4 || strings.Count(pf, "icmp6-type 133 ") != 4 || strings.Count(pf, "port 53 ") != 8 {
		t.Fatal(pf)
	}
	for _, line := range strings.Split(pf, "\n") {
		if !strings.Contains(line, "_svc_") {
			continue
		}
		if !strings.Contains(line, ` on "em2" `) && !strings.Contains(line, ` on "em3" `) {
			t.Fatal(line)
		}
		if strings.Contains(line, "icmp6-type 134") && (!strings.HasPrefix(line, "pass out quick") || !strings.Contains(line, "from fe80::/10") || !strings.Contains(line, "code 0 no state")) {
			t.Fatal(line)
		}
	}
	old, _, _, _ := observedFixture(t)
	change, e := PreviewPolicyChange(old, c)
	if e != nil || !bytes.Contains(change.Export(), []byte("gateway_services")) || !bytes.Contains(out.Canonical(), []byte("gateway_services")) {
		t.Fatal(e)
	}
	for _, r := range [][2]string{{"192.168.51.1/24", "192.168.51.2/24"}, {"2001:db8:48::1/64", "2001:db8:48::2/64"}, {"fe80::3/64", "2001:db8:48::3/64"}} {
		bad := bytes.ReplaceAll(snapshot, []byte(r[0]), []byte(r[1]))
		if f, e := FactsFromObserved(c, protected, bad); e == nil {
			if _, e = CompilePublications(c, f); e == nil {
				t.Fatal("accepted drift", r)
			}
		}
	}
}

func TestGatewayProfileOptIn(t *testing.T) {
	raw, protected, snapshot := serviceCandidate(t)
	for _, tc := range []struct{ before, after string }{
		{serviceProfile, "openbsd-7.9-routed-static-v1"},
		{`"gateway_services"`, `"omitted"`},
		{`"lan_dmz": "deny"`, `"lan_dmz": "allow"`},
		{`"wan": "em0"`, `"wan": "em5"`},
		{`"gateway-dmz"`, `"other"`},
		{`"lan": "em2"`, `"lan": "em1"`},
		{`"lan": "em2"`, `"lan": "em3"`},
		{`"delegation": "2001:db8:48::/60"`, `"delegation": ""`},
	} {
		t.Run(tc.after, func(t *testing.T) {
			data := bytes.Replace(raw, []byte(tc.before), []byte(tc.after), 1)
			if bytes.Equal(data, raw) {
				t.Fatal("fixture did not change")
			}
			c, err := ParseCandidate(data)
			if err != nil {
				return
			}
			f, err := FactsFromObserved(c, protected, snapshot)
			if err != nil {
				return
			}
			if _, err = CompilePublications(c, f); err == nil {
				t.Fatal("admitted an incompatible service binding")
			}
		})
	}
}

func TestManagedStaticProjection(t *testing.T) {
	raw, protected, snapshot := serviceCandidate(t)
	next := strings.NewReplacer(serviceProfile, managedProfile,
		"\"wan_mode\": \"dhcp\"", "\"wan_mode\": \"static\"",
		"\"wan_addr\": \"\"", "\"wan_addr\": \"198.51.100.3/24\"",
		"\"next_hop\": \"\"", "\"next_hop\": \"198.51.100.4\"",
		"192.168.51.1/24", "192.168.51.3/24", "192.168.60.1/24", "192.168.60.3/24").Replace(string(raw))
	c, err := ParseCandidate([]byte(next))
	if err != nil {
		t.Fatal(err)
	}
	facts, err := FactsFromObserved(c, protected, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	out, err := CompilePublications(c, facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"192.168.51.3", "192.168.60.3"} {
		if !bytes.Contains(out.PF(), []byte("to "+addr+" port 53")) {
			t.Fatal("missing target listener", addr)
		}
	}
	if !bytes.Contains(facts, []byte("198.51.100.3/24")) {
		t.Fatal("WAN not projected")
	}
	for _, bad := range []string{strings.Replace(string(snapshot), "192.168.51.1/24", "192.168.52.1/24", 1), strings.Replace(string(snapshot), "192.168.60.1/24", "192.168.60.1/24\",\"192.168.60.2/24", 1)} {
		if _, err := FactsFromObserved(c, protected, []byte(bad)); err == nil {
			t.Fatal("admitted drift")
		}
	}
	if _, err := ParseCandidate(bytes.Replace(raw, []byte(serviceProfile), []byte(managedProfile), 1)); err == nil {
		t.Fatal("admitted dynamic WAN")
	}
}
