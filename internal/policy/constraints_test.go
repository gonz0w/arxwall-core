// SPDX-License-Identifier: BSD-3-Clause
package policy

import (
	"errors"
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
