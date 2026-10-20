// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestPolicyRefusals(t *testing.T) {
	raw := goldens(t).Valid[0].Input
	tests := map[string]func(map[string]any){
		"unknown-zone-key":    func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["extra"] = true },
		"duplicate-interface": func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["interfaces"] = []any{"em1"} },
		"interface-group":     func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["interfaces"] = []any{"egress:network"} },
		"host-bits":           func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["networks"] = []any{"192.0.2.1/24"} },
		"mapped-prefix": func(m map[string]any) {
			m["zones"].([]any)[0].(map[string]any)["networks"] = []any{"::ffff:192.0.2.0/120"}
		},
		"duplicate-prefix": func(m map[string]any) {
			m["zones"].([]any)[0].(map[string]any)["networks"] = []any{"198.51.100.0/24", "198.51.100.0/24"}
		},
		"two-transit":      func(m map[string]any) { m["zones"].([]any)[1].(map[string]any)["scope"] = "transit" },
		"display-control":  func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["name"] = "x\u0085" },
		"display-bidi":     func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["name"] = "x\u202e" },
		"wrong-enabled":    func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["enabled"] = "true" },
		"dangling-service": func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["service_id"] = "absent" },
		"wrong-family":     func(m map[string]any) { m["rules"].([]any)[0].(map[string]any)["family"] = "ipv6" },
		"zero-ranges":      func(m map[string]any) { m["services"].([]any)[0].(map[string]any)["ports"] = []any{} },
		"overlapping-ranges": func(m map[string]any) {
			m["services"].([]any)[0].(map[string]any)["ports"] = []any{map[string]any{"first": 1, "last": 10}, map[string]any{"first": 10, "last": 11}}
		},
		"unsorted-types": func(m map[string]any) { m["services"].([]any)[1].(map[string]any)["icmp_types"] = []any{8, 0} },
		"management-broadcast": func(m map[string]any) {
			m["management_path"].(map[string]any)["destination_address"] = "255.255.255.255"
		},
		"management-profile":  func(m map[string]any) { m["management_path"].(map[string]any)["transport_profile"] = "claimed-header" },
		"management-port-cap": func(m map[string]any) { m["management_path"].(map[string]any)["destination_port"] = 65536 },
		"prefix-cap": func(m map[string]any) {
			a := []any{}
			for i := 0; i < 65; i++ {
				a = append(a, "198.51.100.0/24")
			}
			m["zones"].([]any)[0].(map[string]any)["networks"] = a
		},
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			if _, e := ParseCandidate(mutate(t, raw, fn)); e == nil {
				t.Fatal("invalid intent accepted")
			}
		})
	}
	unsupported := mutate(t, raw, func(m map[string]any) { m["translations"] = []any{map[string]any{}} })
	if _, e := ParseCandidate(unsupported); !errors.Is(e, ErrUnsupported) {
		t.Fatal("translation silently handled", e)
	}
}
func TestPolicyBoundaries(t *testing.T) {
	for _, n := range []int{1, 32, 33} {
		if identifier(strings.Repeat("a", n)) != (n <= 32) {
			t.Fatal("identifier boundary")
		}
	}
	if !iface("a") || !iface(strings.Repeat("a", 15)) || iface(strings.Repeat("a", 16)) || iface("1em") {
		t.Fatal("interface boundary")
	}
	if !display(strings.Repeat("é", 64)) || display(strings.Repeat("é", 65)) {
		t.Fatal("display UTF-8 byte bound")
	}
	var max vector
	for _, v := range goldens(t).Valid {
		if v.ID == "maximum-shaped-collections" {
			max = v
		}
	}
	if max.Input == "" {
		t.Fatal("missing independent maxima")
	}
	for _, key := range []string{"zones", "services", "rules"} {
		t.Run(key+"-cap-plus-one", func(t *testing.T) {
			b := mutate(t, max.Input, func(m map[string]any) { a := m[key].([]any); m[key] = append(a, a[0]) })
			if _, e := ParseCandidate(b); e == nil {
				t.Fatal("collection cap+1 accepted")
			}
		})
	}
	if (&Candidate{}).Revision() != "" || (*Candidate)(nil).Canonical() != nil {
		t.Fatal("zero value available")
	}
}

func catalog(t *testing.T, zones int) map[string]any {
	t.Helper()
	var m map[string]any
	if e := json.Unmarshal([]byte(goldens(t).Valid[0].Input), &m); e != nil {
		t.Fatal(e)
	}
	zs := []any{}
	for i := 0; i < zones; i++ {
		zs = append(zs, map[string]any{"id": "z" + strconv.Itoa(i), "name": "Zone", "scope": "local", "interfaces": []any{"em" + strconv.Itoa(i)}, "networks": []any{"10." + strconv.Itoa(i) + ".0.0/16"}})
	}
	m["zones"] = zs
	m["services"] = []any{}
	m["rules"] = []any{}
	m["management_path"] = map[string]any{"zone_id": "z0", "family": "ipv4", "source_cidrs": []any{"10.0.0.1/32"}, "destination_address": "10.0.0.1", "destination_port": 65535, "transport_profile": "fresh-authenticated-path-v1"}
	return m
}
func TestIsolatedCollectionLimits(t *testing.T) {
	check := func(name string, m map[string]any, want bool) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			b, e := json.Marshal(m)
			if e != nil {
				t.Fatal(e)
			}
			_, e = ParseCandidate(b)
			if (e == nil) != want {
				t.Fatal("isolated limit", e)
			}
		})
	}
	for _, n := range []int{16, 17} {
		check("zones"+strconv.Itoa(n), catalog(t, n), n == 16)
	}
	for _, n := range []int{64, 65} {
		m := catalog(t, 2)
		for zi, z := range m["zones"].([]any) {
			names := []any{}
			for i := zi; i < n; i += 2 {
				names = append(names, "ix"+strconv.Itoa(i))
			}
			z.(map[string]any)["interfaces"] = names
		}
		check("interfaces"+strconv.Itoa(n), m, n == 64)
	}
	for _, n := range []int{64, 65} {
		m := catalog(t, 1)
		ps := []any{}
		for i := 0; i < n; i++ {
			ps = append(ps, "10.0."+strconv.Itoa(i)+".0/24")
		}
		m["zones"].([]any)[0].(map[string]any)["networks"] = ps
		check("networks"+strconv.Itoa(n), m, n == 64)
		m = catalog(t, 1)
		ps = []any{}
		for i := 0; i < n; i++ {
			ps = append(ps, "10.0.0."+strconv.Itoa(i)+"/32")
		}
		m["management_path"].(map[string]any)["source_cidrs"] = ps
		check("management-prefixes"+strconv.Itoa(n), m, n == 64)
	}
	for _, protocol := range []string{"tcp", "icmp"} {
		for _, n := range []int{32, 33} {
			m := catalog(t, 1)
			ports, types := []any{}, []any{}
			for i := 0; i < n; i++ {
				if protocol == "tcp" {
					ports = append(ports, map[string]any{"first": 1 + i*2, "last": 1 + i*2})
				} else {
					types = append(types, i)
				}
			}
			m["services"] = []any{map[string]any{"id": "svc", "name": "Service", "protocol": protocol, "ports": ports, "icmp_types": types}}
			check(protocol+strconv.Itoa(n), m, n == 32)
		}
	}
	for _, n := range []int{256, 257} {
		m := catalog(t, 1)
		ss := []any{}
		for i := 0; i < n; i++ {
			ss = append(ss, map[string]any{"id": "s" + strconv.Itoa(i), "name": "Service", "protocol": "udp", "ports": []any{map[string]any{"first": 65535, "last": 65535}}, "icmp_types": []any{}})
		}
		m["services"] = ss
		check("services"+strconv.Itoa(n), m, n == 256)
	}
	for _, n := range []int{512, 513} {
		m := catalog(t, 1)
		m["services"] = []any{map[string]any{"id": "icmp", "name": "ICMP zero and maximum", "protocol": "icmp", "ports": []any{}, "icmp_types": []any{0, 255}}}
		rs := []any{}
		for i := 0; i < n; i++ {
			rs = append(rs, map[string]any{"id": "r" + strconv.Itoa(i), "name": "Rule", "enabled": false, "action": "deny", "family": "ipv4", "source": map[string]any{"zone_id": "z0", "cidrs": []any{"10.0.0.1/32"}}, "destination": map[string]any{"zone_id": "z0", "cidrs": []any{"10.0.0.2/32"}}, "service_id": "icmp", "log": "none"})
		}
		m["rules"] = rs
		check("rules"+strconv.Itoa(n), m, n == 512)
	}
}

func TestDisplayRejectsUnicodeRepair(t *testing.T) {
	raw := []byte(goldens(t).Valid[0].Input)
	needle := []byte(`"Transit"`)
	if !bytes.Contains(raw, needle) {
		t.Fatal("fixture display changed")
	}
	for _, bad := range [][]byte{{'"', 0xff, '"'}, []byte(`"\udc00"`), []byte(`"\ud800x"`), []byte(`"\ud800\u0041"`)} {
		in := bytes.Replace(raw, needle, bad, 1)
		if _, e := ParseCandidate(in); e == nil {
			t.Fatal("display Unicode repaired")
		}
	}
	for _, valid := range []string{`"�"`, `"\\udc00"`, `"\ud83d\ude42"`} {
		if _, e := ParseCandidate(bytes.Replace(raw, needle, []byte(valid), 1)); e != nil {
			t.Fatal("valid display text rejected", e)
		}
	}
}

func TestExactScalarAndIdentityRefusals(t *testing.T) {
	raw := goldens(t).Valid[0].Input
	for _, n := range []int{128, 129} {
		b := mutate(t, raw, func(m map[string]any) { m["zones"].([]any)[0].(map[string]any)["name"] = strings.Repeat("a", n) })
		if _, e := ParseCandidate(b); (e == nil) != (n == 128) {
			t.Fatal("display exact byte bound", n, e)
		}
	}
	for _, p := range [][2]int{{0, 1}, {1, 65536}, {2, 1}} {
		b := mutate(t, raw, func(m map[string]any) {
			m["services"].([]any)[0].(map[string]any)["ports"] = []any{map[string]any{"first": p[0], "last": p[1]}}
		})
		if _, e := ParseCandidate(b); e == nil {
			t.Fatal("invalid range accepted", p)
		}
	}
	b := mutate(t, raw, func(m map[string]any) { m["services"].([]any)[1].(map[string]any)["icmp_types"] = []any{256} })
	if _, e := ParseCandidate(b); e == nil {
		t.Fatal("ICMP type cap+1 accepted")
	}
	for _, key := range []string{"zones", "services", "rules"} {
		b := mutate(t, raw, func(m map[string]any) {
			a := m[key].([]any)
			copy := map[string]any{}
			for k, v := range a[0].(map[string]any) {
				copy[k] = v
			}
			if key == "zones" {
				copy["interfaces"] = []any{"em9"}
				copy["networks"] = []any{"203.0.113.0/24"}
				copy["scope"] = "local"
				m["rules"] = []any{}
			}
			m[key] = append(a, copy)
		})
		if _, e := ParseCandidate(b); e == nil {
			t.Fatal("duplicate identity accepted", key)
		}
	}
}
